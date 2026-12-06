Name: aegistrace
Version: 1.0.0~rc1
Release: 1%{?dist}
Summary: AegisTrace endpoint telemetry agent
License: MIT
URL: https://github.com/0x5t4l1n/AegisTrace
Source0: aegistrace-1.0.0rc1.tar.gz
BuildArch: noarch
BuildRequires: python3-pip, python3-build, python3-setuptools, systemd-rpm-macros
Requires: python3 >= 3.12, python3-psutil, systemd
%{?systemd_requires}

%description
Linux system and security telemetry for enrolled AegisTrace endpoints.

%prep
%autosetup -n aegistrace-1.0.0rc1
%build
python3 -m build --wheel --no-isolation
%install
sh packaging/stage.sh %{buildroot}
%post
systemd-sysusers aegistrace.conf
systemd-tmpfiles --create aegistrace.conf
%systemd_post aegistrace.service
%preun
%systemd_preun aegistrace.service
%postun
%systemd_postun_with_restart aegistrace.service

%files
/usr/bin/aegistrace
/usr/lib/aegistrace
%{_unitdir}/aegistrace.service
/usr/lib/sysusers.d/aegistrace.conf
/usr/lib/tmpfiles.d/aegistrace.conf
%license /usr/share/licenses/aegistrace/LICENSE
