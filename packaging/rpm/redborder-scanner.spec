Name:           redborder-scanner
Version:        %{__version}
Release:        %{__release}%{?dist}
Summary:        redBorder vulnerability scanner engine (rb-scanner)
License:        AGPL 3.0
URL:            https://github.com/redBorder/redborder-scanner
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.22
Requires:       libcap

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
no daemon.

%prep
%setup -qn %{name}-%{version}

%build
export CGO_ENABLED=0
go build -trimpath -ldflags="-w -s -X redborder-scanner/internal/version.Version=%{version}" \
  -o bin/rb-scanner ./cmd/rb-scanner

%check
go test ./...

%install
install -d %{buildroot}/usr/lib/redborder/bin
install -d %{buildroot}%{_sharedstatedir}/rb-scanner/runs
install -d %{buildroot}%{_localstatedir}/log/rb-scanner
install -p -m 0755 bin/rb-scanner %{buildroot}/usr/lib/redborder/bin/rb-scanner

%post
# ICMP discovery without running as root
/usr/sbin/setcap cap_net_raw+ep /usr/lib/redborder/bin/rb-scanner 2>/dev/null || :
# the engine runs with the user of whoever starts it: the webui on the
# managers, redborder-satellite on the proxies
for g in webui redborder-satellite; do
  if getent group $g >/dev/null; then
    chgrp $g %{_sharedstatedir}/rb-scanner %{_sharedstatedir}/rb-scanner/runs %{_localstatedir}/log/rb-scanner
    chmod 0770 %{_sharedstatedir}/rb-scanner %{_sharedstatedir}/rb-scanner/runs %{_localstatedir}/log/rb-scanner
    break
  fi
done
exit 0

%files
%license LICENSE
%doc README.md
/usr/lib/redborder/bin/rb-scanner
%dir %attr(0750, root, root) %{_sharedstatedir}/rb-scanner
%dir %attr(0750, root, root) %{_sharedstatedir}/rb-scanner/runs
%dir %attr(0750, root, root) %{_localstatedir}/log/rb-scanner

%changelog
* Sat Dec 05 2026 redBorder <info@redborder.com> - 1.0.0-1
- First release: own scanning engine replacing nmap and rb-scanner-request.
