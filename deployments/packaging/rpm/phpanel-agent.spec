Name:           phpanel-agent
Version:        0.1.0
Release:        1%{?dist}
Summary:        PHPanel Server Agent

License:        AGPL-3.0-or-later
URL:            https://github.com/pidginhost/phpanel-server-agent

%description
Manages hosting services (web, mail, DNS, databases) on server nodes.
Communicates with PHPanel Core via gRPC + mTLS.

%install
mkdir -p %{buildroot}/usr/share/phpanel-agent
mkdir -p %{buildroot}/usr/lib/systemd/system
cp %{_sourcedir}/phpanel-agent %{buildroot}/usr/share/phpanel-agent/
cp %{_sourcedir}/phpanel-agent-tool %{buildroot}/usr/share/phpanel-agent/
cp %{_sourcedir}/phpanel-cgexec %{buildroot}/usr/share/phpanel-agent/
cp %{_sourcedir}/agent.example.yaml %{buildroot}/usr/share/phpanel-agent/
cp %{_sourcedir}/install-agent-runtime.sh %{buildroot}/usr/share/phpanel-agent/
cp %{_sourcedir}/phpanel-agent.service %{buildroot}/usr/lib/systemd/system/
cp %{_sourcedir}/phpanel-agent-rollback.service %{buildroot}/usr/lib/systemd/system/

%post
/usr/share/phpanel-agent/install-agent-runtime.sh

%preun
if [ "$1" -eq 0 ]; then
    systemctl stop phpanel-agent.service || true
    systemctl disable phpanel-agent.service || true
fi

%files
/usr/share/phpanel-agent/phpanel-agent
/usr/share/phpanel-agent/phpanel-agent-tool
/usr/share/phpanel-agent/phpanel-cgexec
/usr/share/phpanel-agent/agent.example.yaml
/usr/share/phpanel-agent/install-agent-runtime.sh
/usr/lib/systemd/system/phpanel-agent.service
/usr/lib/systemd/system/phpanel-agent-rollback.service
