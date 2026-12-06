Name: kernvigil
Version: 1.0.0~rc2
Release: 1%{?dist}
Summary: KernVigil endpoint telemetry agent
License: MIT
URL: https://github.com/0x5t4l1n/KernVigil
Source0: kernvigil-1.0.0rc2.tar.gz
BuildArch: noarch
BuildRequires: python3-pip, python3-build, python3-setuptools, systemd-rpm-macros
Requires: python3 >= 3.12, python3-psutil, systemd
%{?systemd_requires}

%description
Linux system and security telemetry for enrolled KernVigil endpoints.

%prep
%autosetup -n kernvigil-1.0.0rc2
%build
python3 -m build --wheel --no-isolation
%install
sh packaging/stage.sh %{buildroot}
%post
systemd-sysusers kernvigil.conf
systemd-tmpfiles --create kernvigil.conf
%systemd_post kernvigil.service
%preun
%systemd_preun kernvigil.service
%postun
%systemd_postun_with_restart kernvigil.service

%files
/usr/bin/kernvigil
/usr/lib/kernvigil
%{_unitdir}/kernvigil.service
/usr/lib/sysusers.d/kernvigil.conf
/usr/lib/tmpfiles.d/kernvigil.conf
%license /usr/share/licenses/kernvigil/LICENSE
