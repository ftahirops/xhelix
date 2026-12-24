# Consumes only a freshly built, isolated and verified release payload.
%{!?release_payload:%{error:use make rpm (release_payload is required)}}
%{!?release_version:%{error:use make rpm (release_version is required)}}
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1

Name: xhelix
Version: %{release_version}
Release: 1
Summary: Linux runtime security agent
License: Apache-2.0
URL: https://github.com/xhelix/xhelix
BuildArch: x86_64
Requires: systemd

%description
Runtime security agent with all operator commands, complete rule families,
IOCs, module SBOM and a SHA-256 payload manifest. The manifest declares
full or explicitly opted-in limited-telemetry capabilities.

%prep
%build

%install
mkdir -p %{buildroot}
cp -a %{release_payload}/. %{buildroot}/

%files
/usr/local/bin/*
/usr/share/xhelix
%license /usr/share/doc/xhelix/LICENSE
%{?full_bpf:/usr/lib/xhelix}
%dir %attr(0750,root,root) /var/lib/xhelix
%dir %attr(0750,root,root) /var/log/xhelix
%dir %attr(0750,root,root) /run/xhelix
%config(noreplace) /etc/xhelix/xhelix.yaml
/etc/systemd/system/xhelix.service
/etc/systemd/system/xhelix.slice
/etc/tmpfiles.d/xhelix.conf
/etc/apt/apt.conf.d/99xhelix-integrity
