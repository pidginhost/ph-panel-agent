package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

var postfixQueueIDPattern = regexp.MustCompile(`^[A-F0-9]{5,64}$`)

const (
	mailboxArchiveChunkBytes     = 64 * 1024
	mailboxImportArchiveMaxBytes = int64(512 * 1024 * 1024)
)

// mailService is the panel-facing entry point for mail-stack
// metadata and restricted mail-ops actions. The mail provisioner
// owns DKIM generation; this layer exposes the read side plus
// reviewed single-message Postfix/rspamd actions over gRPC.
type mailService struct {
	agentv1.UnimplementedMailServiceServer

	mp    *mail.Provisioner
	exec  platform.Executor
	store *state.Store
}

// NewMailService is the public constructor cmd/agent/main.go uses
// to wire the MailService gRPC implementation. Lower-case
// internal type stays unexported so other server-side helpers
// can't accidentally take a dependency on the concrete struct.
func NewMailService(mp *mail.Provisioner, exec platform.Executor, store *state.Store) agentv1.MailServiceServer {
	return &mailService{mp: mp, exec: exec, store: store}
}

// openMailbox opens address's mailbox while it holds the lock of
// the tenant whose desired state lists the address, and releases the lock
// before it returns. Resolving the mailbox and opening its Maildir must not
// interleave with a provision, mailbox removal or deprovision of the tenant,
// which hold the same lock. The work after that runs on the pinned Maildir
// descriptor, which a concurrent removal can empty but not redirect, so a
// slow client never holds up the tenant's provisioning or the reconciler.
// A lock failure is returned as a gRPC status, an open failure as is.
func (s *mailService) openMailbox(ctx context.Context, address string, importing bool) (*mail.Mailbox, error) {
	mailbox, _, err := s.openOwnedMailbox(ctx, address, importing)
	return mailbox, err
}

// openOwnedMailbox is openMailbox that also returns the owning tenant as
// desired state lists it under the lock.
func (s *mailService) openOwnedMailbox(ctx context.Context, address string, importing bool) (*mail.Mailbox, *agentv1.Tenant, error) {
	owner, unlock, err := s.lockMailbox(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	mailbox, err := s.mp.OpenMailboxForTenant(owner.GetUsername(), address, importing)
	return mailbox, owner, err
}

// mailboxError reports err under code unless it already is a gRPC status.
func mailboxError(code codes.Code, op string, err error) error {
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Errorf(code, "%s: %v", op, err)
}

// lockMailbox takes the lock of the tenant whose desired state lists address
// and returns its owner and release. The owner is looked up again under the lock: a
// mailbox removed or moved to another tenant while the call waited is
// refused.
func (s *mailService) lockMailbox(ctx context.Context, address string) (*agentv1.Tenant, func(), error) {
	if s.store == nil {
		return nil, nil, status.Error(codes.Internal, "state store is not configured")
	}
	owner, err := s.mailboxOwner(address)
	if err != nil {
		return nil, nil, err
	}
	unlock, err := s.store.TenantLocks().Lock(ctx, owner.GetId())
	if err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	current, err := s.mailboxOwner(address)
	if err == nil && current.GetId() != owner.GetId() {
		err = status.Errorf(codes.Aborted, "mailbox %q changed owner while waiting; retry", address)
	}
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return current, unlock, nil
}

// mailboxOwner returns the one tenant whose desired state lists
// address, in any letter case and status: mail stays reachable while a
// tenant is suspended.
func (s *mailService) mailboxOwner(address string) (*agentv1.Tenant, error) {
	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Error(codes.Internal, "load desired state failed")
	}
	want := strings.ToLower(strings.TrimSpace(address))
	var owner *agentv1.Tenant
	for _, tenant := range desired.GetTenants() {
		for _, email := range tenant.GetEmails() {
			if strings.ToLower(strings.TrimSpace(email.GetAddress())) != want {
				continue
			}
			if owner != nil && owner.GetId() != tenant.GetId() {
				return nil, status.Errorf(codes.FailedPrecondition, "mailbox %q is listed by more than one tenant", want)
			}
			owner = tenant
		}
	}
	if owner == nil || owner.GetId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "mailbox %q is not provisioned", want)
	}
	return owner, nil
}

// GetMailDNS returns the DKIM TXT record value the panel should
// publish under <selector>._domainkey.<domain>, plus the
// hostname callers should use for the domain's MX target. When
// the agent's mail provisioner has no key for the domain yet,
// dkim_record.present=false and the panel can retry after the
// next mail-account push.
func (s *mailService) GetMailDNS(_ context.Context, req *agentv1.GetMailDNSRequest) (*agentv1.GetMailDNSResponse, error) {
	if req == nil || strings.TrimSpace(req.Domain) == "" {
		return nil, status.Error(codes.InvalidArgument, "domain is required")
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))

	// MailHost is intentionally left empty: the agent's own
	// hostname can resolve to a cluster-internal (RFC1918) IP for
	// internal traffic, which would break external delivery if
	// the panel uses it as the MX target. Returning empty makes
	// the panel fall back to mail.<domain>, an A record it
	// publishes itself in the tenant zone — guaranteed to resolve
	// to the agent's public IP we send below.
	ipv4, ipv6 := detectGlobalIPs()

	resp := &agentv1.GetMailDNSResponse{
		MailHost: "",
		MailIpv4: ipv4,
		MailIpv6: ipv6,
		DkimRecord: &agentv1.DKIMRecord{
			Present: false,
		},
	}
	if s.mp != nil {
		selector, value, present, err := s.mp.DKIMRecord(domain)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "dkim lookup: %v", err)
		}
		resp.DkimRecord.Selector = selector
		resp.DkimRecord.Value = value
		resp.DkimRecord.Present = present
	}
	return resp, nil
}

// ManageMailQueue performs a single-message Postfix queue action.
// The RPC deliberately accepts only a validated queue ID so panel
// callers cannot reach broad selectors like ALL through postsuper.
func (s *mailService) ManageMailQueue(ctx context.Context, req *agentv1.ManageMailQueueRequest) (*agentv1.MailActionResult, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	queueID, err := normalizePostfixQueueID(req.GetQueueId())
	if err != nil {
		return nil, err
	}
	flag, err := postsuperFlag(req.GetAction())
	if err != nil {
		return nil, err
	}
	if s.exec == nil {
		return nil, status.Error(codes.Internal, "mail executor is not configured")
	}
	res, runErr := s.exec.Run(ctx, "postsuper", flag, queueID)
	if runErr != nil {
		return nil, status.Errorf(codes.Internal, "postsuper: %v", runErr)
	}
	return mailActionResult("postsuper", res), nil
}

// LearnQueuedMessage reads one queued message with postcat and feeds
// the message body to rspamc learn_spam / learn_ham over stdin.
func (s *mailService) LearnQueuedMessage(ctx context.Context, req *agentv1.LearnQueuedMessageRequest) (*agentv1.MailActionResult, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	queueID, err := normalizePostfixQueueID(req.GetQueueId())
	if err != nil {
		return nil, err
	}
	learnCommand, err := rspamdLearnCommand(req.GetLearnClass())
	if err != nil {
		return nil, err
	}
	if s.exec == nil {
		return nil, status.Error(codes.Internal, "mail executor is not configured")
	}
	inputExec, ok := s.exec.(platform.InputExecutor)
	if !ok {
		return nil, status.Error(codes.Internal, "mail executor cannot pass stdin")
	}

	message, runErr := s.exec.Run(ctx, "postcat", "-q", queueID)
	if runErr != nil {
		return nil, status.Errorf(codes.Internal, "postcat: %v", runErr)
	}
	if message.ExitCode != 0 {
		return mailActionResult("postcat", message), nil
	}

	res, runErr := inputExec.RunInput(ctx, message.Stdout, "rspamc", learnCommand)
	if runErr != nil {
		return nil, status.Errorf(codes.Internal, "rspamc: %v", runErr)
	}
	return mailActionResult("rspamc", res), nil
}

func (s *mailService) ExportMailbox(req *agentv1.ExportMailboxRequest, stream grpc.ServerStreamingServer[agentv1.MailboxArchiveChunk]) error {
	if req == nil || strings.TrimSpace(req.Address) == "" {
		return status.Error(codes.InvalidArgument, "address is required")
	}
	if s.mp == nil {
		return status.Error(codes.Internal, "mail provisioner is not configured")
	}
	mailbox, err := s.openMailbox(stream.Context(), req.Address, false)
	if err != nil {
		return mailboxError(codes.Internal, "mailbox export", err)
	}
	// Every return below waits for the archive goroutine first.
	defer mailbox.Close() //nolint:errcheck
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		err := mailbox.ExportArchive(stream.Context(), pw)
		_ = pw.CloseWithError(err)
		errCh <- err
	}()

	buf := make([]byte, mailboxArchiveChunkBytes)
	for {
		n, err := pr.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			if sendErr := stream.Send(&agentv1.MailboxArchiveChunk{Data: chunk}); sendErr != nil {
				_ = pr.CloseWithError(sendErr)
				_ = <-errCh
				return sendErr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			archiveErr := <-errCh
			if archiveErr != nil {
				return status.Errorf(codes.Internal, "mailbox export: %v", archiveErr)
			}
			return status.Errorf(codes.Internal, "mailbox export: %v", err)
		}
	}
	if err := <-errCh; err != nil {
		return status.Errorf(codes.Internal, "mailbox export: %v", err)
	}
	return nil
}

func (s *mailService) ImportMailbox(stream grpc.ClientStreamingServer[agentv1.ImportMailboxRequest, agentv1.MailboxImportResponse]) error {
	if s.mp == nil {
		return status.Error(codes.Internal, "mail provisioner is not configured")
	}
	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return status.Error(codes.InvalidArgument, "metadata is required")
		}
		return status.Errorf(codes.Internal, "mailbox import receive: %v", err)
	}
	meta := first.GetMetadata()
	if meta == nil || strings.TrimSpace(meta.Address) == "" {
		return status.Error(codes.InvalidArgument, "address metadata is required")
	}
	mailbox, owner, err := s.openOwnedMailbox(stream.Context(), meta.Address, true)
	if err != nil {
		return mailboxError(codes.InvalidArgument, "mailbox import", err)
	}
	limits := mail.ArchiveLimitsFor(owner.GetLimits().GetDiskQuotaBytes(), owner.GetLimits().GetInodesHard())
	// Every return below waits for the import goroutine first.
	defer mailbox.Close() //nolint:errcheck

	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		err := mailbox.ImportArchiveWithin(stream.Context(), pr, limits)
		// Extraction may fail before reading any bytes, or partway through a
		// chunk. Wake a writer blocked in Write before publishing the result.
		_ = pr.CloseWithError(err)
		errCh <- err
	}()
	stop := context.AfterFunc(stream.Context(), func() {
		_ = pr.CloseWithError(stream.Context().Err())
	})
	defer stop()
	defer func() {
		// io.PipeWriter.Close always returns nil, including repeated closes.
		_ = pw.Close()
	}()

	var total int64
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			_ = pw.Close()
			importErr := <-errCh
			if total == 0 {
				return status.Error(codes.InvalidArgument, "archive data is required")
			}
			if importErr != nil {
				return status.Errorf(codes.InvalidArgument, "mailbox import: %v", importErr)
			}
			return stream.SendAndClose(&agentv1.MailboxImportResponse{
				Success:       true,
				Message:       "mailbox import completed",
				BytesImported: total,
			})
		}
		if err != nil {
			_ = pw.CloseWithError(err)
			_ = <-errCh
			return status.Errorf(codes.Internal, "mailbox import receive: %v", err)
		}
		if req.GetMetadata() != nil {
			_ = pw.CloseWithError(fmt.Errorf("metadata sent after import started"))
			_ = <-errCh
			return status.Error(codes.InvalidArgument, "metadata must be sent once before archive data")
		}
		chunk := req.GetData()
		if len(chunk) == 0 {
			continue
		}
		total += int64(len(chunk))
		if total > mailboxImportArchiveMaxBytes {
			_ = pw.CloseWithError(fmt.Errorf("archive exceeds %d bytes", mailboxImportArchiveMaxBytes))
			_ = <-errCh
			return status.Errorf(codes.ResourceExhausted, "mailbox archive exceeds %d bytes", mailboxImportArchiveMaxBytes)
		}
		if _, err := pw.Write(chunk); err != nil {
			_ = <-errCh
			return status.Errorf(codes.InvalidArgument, "mailbox import: %v", err)
		}
	}
}

func (s *mailService) GetMailboxUsage(ctx context.Context, req *agentv1.GetMailboxUsageRequest) (*agentv1.MailboxUsageResponse, error) {
	if req == nil || strings.TrimSpace(req.Address) == "" {
		return nil, status.Error(codes.InvalidArgument, "address is required")
	}
	if s.mp == nil {
		return nil, status.Error(codes.Internal, "mail provisioner is not configured")
	}
	mailbox, err := s.openMailbox(ctx, req.Address, false)
	if err != nil {
		return nil, mailboxError(codes.InvalidArgument, "mailbox usage", err)
	}
	defer mailbox.Close() //nolint:errcheck
	usage, err := mailbox.Usage(ctx)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "mailbox usage: %v", err)
	}
	return mailboxUsageResponse(usage), nil
}

func (s *mailService) CleanupMailbox(ctx context.Context, req *agentv1.CleanupMailboxRequest) (*agentv1.MailboxCleanupResponse, error) {
	if req == nil || strings.TrimSpace(req.Address) == "" {
		return nil, status.Error(codes.InvalidArgument, "address is required")
	}
	if s.mp == nil {
		return nil, status.Error(codes.Internal, "mail provisioner is not configured")
	}
	var cleanup func(*mail.Mailbox) (mail.CleanupResult, error)
	switch req.GetAction() {
	case agentv1.MailboxCleanupAction_MAILBOX_CLEANUP_ACTION_EMPTY_FOLDER:
		if !isEmptyFolderActionAllowed(req.GetFolder()) {
			return nil, status.Error(codes.InvalidArgument, "empty folder is limited to Trash/Junk/Spam")
		}
		cleanup = func(m *mail.Mailbox) (mail.CleanupResult, error) {
			return m.EmptyFolder(ctx, req.GetFolder())
		}
	case agentv1.MailboxCleanupAction_MAILBOX_CLEANUP_ACTION_DELETE_OLDER_THAN:
		if req.GetOlderThanDays() == 0 {
			return nil, status.Error(codes.InvalidArgument, "older_than_days is required")
		}
		cutoff := time.Now().Add(-time.Duration(req.GetOlderThanDays()) * 24 * time.Hour)
		cleanup = func(m *mail.Mailbox) (mail.CleanupResult, error) {
			return m.DeleteMessagesOlderThan(ctx, req.GetFolder(), cutoff)
		}
	default:
		return nil, status.Error(codes.InvalidArgument, "cleanup action is required")
	}
	mailbox, err := s.openMailbox(ctx, req.Address, false)
	if err != nil {
		return nil, mailboxError(codes.InvalidArgument, "mailbox cleanup", err)
	}
	defer mailbox.Close() //nolint:errcheck
	result, err := cleanup(mailbox)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "mailbox cleanup: %v", err)
	}
	return &agentv1.MailboxCleanupResponse{
		Success:         true,
		Message:         "mailbox cleanup completed",
		RemovedMessages: result.RemovedMessages,
		RemovedBytes:    result.RemovedBytes,
		Usage:           mailboxUsageResponse(result.Usage),
	}, nil
}

func mailboxUsageResponse(usage mail.MailboxUsage) *agentv1.MailboxUsageResponse {
	resp := &agentv1.MailboxUsageResponse{
		Address:       usage.Address,
		TotalBytes:    usage.TotalBytes,
		TotalMessages: usage.TotalMessages,
	}
	for _, folder := range usage.Folders {
		resp.Folders = append(resp.Folders, &agentv1.MailboxFolderUsage{
			Folder:      folder.Folder,
			DisplayName: folder.DisplayName,
			Bytes:       folder.Bytes,
			Messages:    folder.Messages,
		})
	}
	return resp
}

func isEmptyFolderActionAllowed(folder string) bool {
	switch strings.ToLower(strings.TrimSpace(folder)) {
	case "junk", "spam", "trash":
		return true
	default:
		return false
	}
}

func normalizePostfixQueueID(raw string) (string, error) {
	queueID := strings.ToUpper(strings.TrimSpace(raw))
	if !postfixQueueIDPattern.MatchString(queueID) {
		return "", status.Error(codes.InvalidArgument, "queue_id must be one Postfix queue id")
	}
	return queueID, nil
}

func postsuperFlag(action agentv1.MailQueueAction) (string, error) {
	switch action {
	case agentv1.MailQueueAction_MAIL_QUEUE_ACTION_HOLD:
		return "-h", nil
	case agentv1.MailQueueAction_MAIL_QUEUE_ACTION_RELEASE:
		return "-H", nil
	case agentv1.MailQueueAction_MAIL_QUEUE_ACTION_DELETE:
		return "-d", nil
	case agentv1.MailQueueAction_MAIL_QUEUE_ACTION_REQUEUE:
		return "-r", nil
	default:
		return "", status.Error(codes.InvalidArgument, "mail queue action is required")
	}
}

func rspamdLearnCommand(class agentv1.RspamdLearnClass) (string, error) {
	switch class {
	case agentv1.RspamdLearnClass_RSPAMD_LEARN_CLASS_SPAM:
		return "learn_spam", nil
	case agentv1.RspamdLearnClass_RSPAMD_LEARN_CLASS_HAM:
		return "learn_ham", nil
	default:
		return "", status.Error(codes.InvalidArgument, "learn_class is required")
	}
}

func mailActionResult(command string, res platform.CmdResult) *agentv1.MailActionResult {
	ok := res.ExitCode == 0
	message := "ok"
	if !ok {
		message = fmt.Sprintf("%s exit code %d", command, res.ExitCode)
	}
	return &agentv1.MailActionResult{
		Success: ok,
		Message: message,
		Stdout:  res.Stdout,
		Stderr:  res.Stderr,
	}
}

// detectGlobalIPs walks the agent's interfaces and returns the
// first globally-routable IPv4/IPv6 it finds. Loopback, link-local,
// and RFC1918 / RFC4193 (private) ranges are skipped because the
// panel publishes the result as a public DNS record (`mail.<domain>
// A`) — a private IP there breaks external mail delivery. The
// panel falls back to the node's stored agent_url host portion
// when this returns empty (covers NAT'd dev boxes that don't have
// a globally-routable address on any local NIC).
func detectGlobalIPs() (ipv4, ipv6 string) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", ""
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		// IsPrivate covers IPv4 RFC1918 (10/8, 172.16/12,
		// 192.168/16) and IPv6 RFC4193 (fc00::/7). It does not
		// cover IPv4 100.64.0.0/10 (CGNAT) — operators behind
		// CGNAT need to set the panel's stored agent_url to a
		// publicly resolvable name; auto-detection can't help.
		if ip.IsPrivate() {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			if ipv4 == "" {
				ipv4 = v4.String()
			}
			continue
		}
		if ipv6 == "" && ip.To16() != nil {
			ipv6 = ip.To16().String()
		}
	}
	return ipv4, ipv6
}
