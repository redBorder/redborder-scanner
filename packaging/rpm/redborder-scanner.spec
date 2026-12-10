Name:           redborder-scanner
Version:        %{__version}
Release:        %{__release}%{?dist}
Summary:        redBorder vulnerability scanner engine (rb-scanner)
License:        AGPL 3.0
URL:            https://github.com/redBorder/redborder-scanner
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.26
BuildRequires:  systemd-rpm-macros
# the runs are systemd units started by the webui/satellite users
Requires:       polkit

# replaces the nmap based poller of the old scanner module
Obsoletes:      rb-scanner-request <= 1.99
Provides:       rb-scanner-request = %{version}

%global debug_package %{nil}

%description
Network vulnerability scanner of redBorder. It finds the live hosts of the
targets, their open ports, services and versions (CPE), runs non-intrusive
checks (weak TLS/SSH, cleartext protocols, exposed databases, default SNMP
communities, OT protocols...) and reports everything to the redBorder web
interface, which matches the CPEs with the NVD. Started on demand by the
webui (locally on managers, through redborder-satellite on proxies): there is
no daemon, each run is a systemd unit of its own (rb-scanner-run@<id>).

%prep
%setup -qn %{name}-%{version}

%build
export CGO_ENABLED=0
go build -mod=vendor -trimpath -ldflags="-w -s -X redborder-scanner/internal/version.Version=%{version}" \
  -o bin/rb-scanner ./cmd/rb-scanner

%check
go vet -mod=vendor ./...
go test -mod=vendor ./...

%install
install -d %{buildroot}/usr/lib/redborder/bin
install -d %{buildroot}%{_sharedstatedir}/rb-scanner/runs
install -d %{buildroot}%{_localstatedir}/log/rb-scanner
install -d %{buildroot}%{_sysconfdir}/rb-scanner/rules.d
install -p -m 0644 rules/*.yaml %{buildroot}%{_sysconfdir}/rb-scanner/rules.d/
install -p -m 0755 bin/rb-scanner %{buildroot}/usr/lib/redborder/bin/rb-scanner
install -D -p -m 0644 packaging/systemd/rb-scanner-run@.service %{buildroot}%{_unitdir}/rb-scanner-run@.service
install -D -p -m 0644 packaging/polkit/50-redborder-scanner.rules %{buildroot}%{_datadir}/polkit-1/rules.d/50-redborder-scanner.rules

%post
# the engine runs with the user of whoever starts it: the webui on the
# managers, redborder-satellite on the proxies
for g in webui redborder-satellite; do
  if getent group "$g" >/dev/null && getent passwd "$g" >/dev/null; then
    chgrp "$g" %{_sharedstatedir}/rb-scanner %{_sharedstatedir}/rb-scanner/runs %{_localstatedir}/log/rb-scanner
    chmod 0770 %{_sharedstatedir}/rb-scanner %{_sharedstatedir}/rb-scanner/runs %{_localstatedir}/log/rb-scanner
    # the run units run as that user (it owns the job files)
    mkdir -p /etc/systemd/system/rb-scanner-run@.service.d
    printf '[Service]\nUser=%s\nGroup=%s\n' "$g" "$g" > /etc/systemd/system/rb-scanner-run@.service.d/user.conf
    break
  fi
done
systemctl daemon-reload >/dev/null 2>&1 || :
exit 0

%postun
if [ $1 -eq 0 ]; then
  rm -rf /etc/systemd/system/rb-scanner-run@.service.d
  systemctl daemon-reload >/dev/null 2>&1 || :
fi
exit 0

%files
%license LICENSE
%doc README.md docs/rules.md
/usr/lib/redborder/bin/rb-scanner
%{_unitdir}/rb-scanner-run@.service
%{_datadir}/polkit-1/rules.d/50-redborder-scanner.rules
%dir %attr(0755, root, root) %{_sysconfdir}/rb-scanner
%dir %attr(0755, root, root) %{_sysconfdir}/rb-scanner/rules.d
%config(noreplace) %attr(0644, root, root) %{_sysconfdir}/rb-scanner/rules.d/*.yaml
%dir %attr(0770, root, root) %{_sharedstatedir}/rb-scanner
%dir %attr(0770, root, root) %{_sharedstatedir}/rb-scanner/runs
%dir %attr(0770, root, root) %{_localstatedir}/log/rb-scanner

%changelog
* Sat Dec 05 2026 redBorder <info@redborder.com> - 1.0.0-1
- First release: own scanning engine replacing nmap and rb-scanner-request.
