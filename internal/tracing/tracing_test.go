package tracing

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/resource"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
)

func TestSetupExportsSpans(t *testing.T) {
	for _, tt := range []struct {
		name        string
		urlEndpoint bool
		serviceName string
		wantService string
	}{
		{name: "host and port", serviceName: " custom-agent ", wantService: "custom-agent"},
		{name: "URL and default service", urlEndpoint: true, serviceName: " ", wantService: "phpanel-agent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OTEL_TRACES_SAMPLER", "always_on")
			previousProvider := otel.GetTracerProvider()
			previousPropagator := otel.GetTextMapPropagator()
			t.Cleanup(func() {
				otel.SetTracerProvider(previousProvider)
				otel.SetTextMapPropagator(previousPropagator)
			})

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			collector := &testTraceCollector{requests: make(chan *collectortrace.ExportTraceServiceRequest, 1)}
			server := grpc.NewServer()
			collectortrace.RegisterTraceServiceServer(server, collector)
			served := make(chan error, 1)
			go func() { served <- server.Serve(listener) }()
			t.Cleanup(func() {
				server.Stop()
				assert.NoError(t, <-served)
			})

			endpoint := listener.Addr().String()
			if tt.urlEndpoint {
				endpoint = "http://" + endpoint
			}
			shutdown, enabled, err := Setup(t.Context(), Config{
				Endpoint: endpoint, Insecure: true, ServiceName: tt.serviceName,
			})
			require.NoError(t, err)
			require.True(t, enabled)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				assert.NoError(t, shutdown(ctx))
			})

			_, span := otel.Tracer("tracing-test").Start(t.Context(), "exported-span")
			span.End()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			require.NoError(t, shutdown(ctx), "shutdown must flush pending spans")

			select {
			case request := <-collector.requests:
				require.Len(t, request.ResourceSpans, 1)
				spans := request.ResourceSpans[0]
				assert.Equal(t, resource.Default().SchemaURL(), spans.SchemaUrl)
				attributes := make(map[string]string)
				for _, attr := range spans.Resource.Attributes {
					attributes[attr.Key] = attr.Value.GetStringValue()
				}
				assert.Equal(t, tt.wantService, attributes["service.name"])
				assert.Equal(t, "opentelemetry", attributes["telemetry.sdk.name"])
				require.Len(t, spans.ScopeSpans, 1)
				require.Len(t, spans.ScopeSpans[0].Spans, 1)
				assert.Equal(t, "exported-span", spans.ScopeSpans[0].Spans[0].Name)
			case <-ctx.Done():
				t.Fatal("collector did not receive the span")
			}
		})
	}
}

type testTraceCollector struct {
	collectortrace.UnimplementedTraceServiceServer
	requests chan *collectortrace.ExportTraceServiceRequest
}

func (c *testTraceCollector) Export(ctx context.Context, req *collectortrace.ExportTraceServiceRequest) (*collectortrace.ExportTraceServiceResponse, error) {
	select {
	case c.requests <- req:
		return &collectortrace.ExportTraceServiceResponse{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSetupDisabledWhenEndpointEmpty(t *testing.T) {
	shutdown, enabled, err := Setup(context.Background(), Config{ServiceName: "phpanel-agent"})
	if err != nil {
		t.Fatalf("Setup returned error: %v", err)
	}
	if enabled {
		t.Fatal("Setup enabled tracing with empty endpoint")
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown returned error: %v", err)
	}
}

func TestUnaryServerInterceptorPassesThrough(t *testing.T) {
	interceptor := UnaryServerInterceptor("phpanel-agent")
	resp, err := interceptor(context.Background(), "request", nil, func(context.Context, any) (any, error) {
		return "response", nil
	})
	if err != nil {
		t.Fatalf("interceptor returned error: %v", err)
	}
	if resp != "response" {
		t.Fatalf("resp = %v", resp)
	}
}
