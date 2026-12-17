from dataclasses import asdict, dataclass, field
from io import BytesIO
from typing import Literal, cast

from pyinfra.api import deploy
from pyinfra.context import host
from pyinfra.facts.deb import DebPackage
from pyinfra.facts.files import Directory
from pyinfra.facts.server import Kernel, LinuxName, Users
from pyinfra.operations import apk, apt, files, server, systemd
from typing_extensions import override

from akinfra_shared.nebula import deploy_nebula
from akinfra_shared.restic import deploy_restic_backup
from akinfra_shared.tools import (
    allocate_subids,
    get_bitwarden_password,
    get_bitwarden_username,
    host_deb_arch,
    install_service,
    needs_sudo,
    parse_debian_version,
    render_template,
)

MY_MODULE = "akinfra_shared"


@deploy("Mitigate Copy Fail")
def mitigate_copyfail():
    if not host.get_fact(Directory, "/etc/modprobe.d"):
        return

    # https://copy.fail/
    if host.get_fact(Kernel) == "Linux":
        mod_name = "algif_aead"
        files.line(
            name=f"Block {mod_name} in modprobe.d",
            path="/etc/modprobe.d/copyfail.conf",
            line=f"install {mod_name} /bin/false",
            ensure_newline=True,
        )
        server.modprobe(
            name=f"Remove {mod_name} from kernel",
            module=mod_name,
            present=False,
        )


@deploy("Mitigate Dirtyfrag")
def mitigate_dirtyfrag():
    if not host.get_fact(Directory, "/etc/modprobe.d"):
        return

    # https://www.openwall.com/lists/oss-security/2026/05/07/8
    # Also mitigates copy-fail 2: https://github.com/0xdeadbeefnetwork/Copy_Fail2-Electric_Boogaloo/issues/8#issuecomment-4408466147
    if host.get_fact(Kernel) == "Linux":
        for mod_name in [
                    "esp4",
                    "esp6",
                    "rxrpc",
                ]:
            files.line(
                name=f"Block {mod_name} in modprobe.d",
                path="/etc/modprobe.d/dirtyfrag.conf",
                line=f"install {mod_name} /bin/false",
                ensure_newline=True,
            )
            server.modprobe(
                name=f"Remove {mod_name} from kernel",
                module=mod_name,
                present=False,
            )


@dataclass(frozen=True)
class SSHDMaxStartups:
    start: int
    rate: int
    full: int

    @override
    def __str__(self):
        return f"{self.start}:{self.rate}:{self.full}"


@dataclass(frozen=True, kw_only=True)
class SSHDConfig:
    port: int = 22
    max_startups: SSHDMaxStartups | None = None
    per_source_penalties_exempt: list[str] = field(default_factory=list)


@deploy("Install SSHd config")
def install_sshd_config():
    if not host.get_fact(Directory, "/etc/ssh"):
        return

    if hasattr(host.data, "sshd_config"):
        config = host.data.sshd_config
        assert isinstance(config, SSHDConfig)
    else:
        config = SSHDConfig()

    sshd_config = render_template(
        "sshd_config.jinja",
        template_vars={"config": config},
    )

    sshd_config_op = files.put(
        name="Install SSHD config",
        dest="/etc/ssh/sshd_config",
        src=BytesIO(sshd_config.encode()),
    )
    server.service(
        name="Reload SSH",
        service="ssh",
        reloaded=True,
        _if=sshd_config_op.did_change,
    )


@deploy("Install APT sources")
def install_apt_sources():
    if host.get_fact(LinuxName) != "Debian":
        return

    apt_sources = render_template(
        "debian.sources.jinja",
        template_vars={},
    )
    files.file(
        name="Remove classic apt sources",
        path="/etc/apt/sources.list",
        present=False,
    )
    sources_op = files.put(
        name="Install apt sources",
        dest="/etc/apt/sources.list.d/debian.sources",
        src=BytesIO(apt_sources.encode()),
    )
    release_op = None
    default_release = getattr(host.data, "apt_default_release", None)
    if default_release:
        release_op = files.put(
            name="Set apt default release",
            dest="/etc/apt/apt.conf.d/01default-release",
            src=BytesIO(f'APT::Default-Release "{default_release}";'.encode()),
        )

    apt.update(
        _if=lambda: (sources_op.did_change()
            or (release_op is not None and release_op.did_change()))
    )


@deploy("Set up network via systemd-networkd/DHCP")
def set_up_network_dhcp() -> None:
    dhcp_macs = getattr(host.data, "dhcp_mac_addresses", [])
    for mac in dhcp_macs:
        network_config = render_template(
            "dhcp.network.jinja",
            template_vars={
                "mac_address": mac,
            },
        )
        config_op = files.put(
            name=f"Set up DHCP for {mac}",
            dest=f"/etc/systemd/network/80-dhcp-{mac.replace(':', '-').lower()}.conf",
                    src=BytesIO(network_config.encode()),
                )
        systemd.service(
            service="systemd-networkd",
            enabled=True,
            running=True,
        )
        systemd.service(
            service="systemd-networkd",
            restarted=True,
            _if=config_op.did_change,
        )


@deploy("Install fail2ban")
def install_fail2ban():
    if host.get_fact(LinuxName) in ["Debian", "Ubuntu"]:
        apt.packages(
            name="Install fail2ban",
            packages=["fail2ban"],
        )
        logtgt_change_op = files.line(
            name="Adjust fail2ban logtarget",
            path="/etc/fail2ban/fail2ban.conf",
            line="^logtarget *=",
            extended_regex=True,
            replace="logtarget = SYSTEMD-JOURNAL",
        )
        systemd.service(
            name="Restart fail2ban",
            service="fail2ban",
            restarted=True,
            _if=logtgt_change_op.did_change,
        )


@deploy("Install default packages")
def install_default_packages():
    if host.get_fact(LinuxName) in ["Debian", "Ubuntu"]:
        install_fail2ban()
        apt.packages(
            name="Install default packages (generic)",
            packages=[
                "acl", "fail2ban", "etckeeper", "logrotate",
                "curl", "rsync",
                "htop", "iotop", "btop", "iftop", "mtr",
                "tcpdump", "ncdu", "mc",
                "micro", "vim-nox", "zsh",
                "systemd-coredump", "mdadm",
                "pipx", "cronie", "extrepo",
                "aptitude", "tmux",
            ],
            update=True,
            present=True,
        )
    apt.packages(
        packages=["cron"],
        present=False
    )
    if host.get_fact(LinuxName) == "Debian":
        apt.packages(
            name="Install default packages (Debian-specific)",
            packages=[
                "apt-listbugs",
            ],
            present=True,
        )

    if host.get_fact(LinuxName).startswith("OpenWrt"):
        apk.packages(
            name="Default OpenWrt packages",
            packages=[
                "htop", "tmux",
                "luci-app-upnp",
                "luci-app-ddns",

                "kmod-usb2", "kmod-usb3", "usbutils",

                "block-mount", "e2fsprogs", "kmod-fs-ext4", "kmod-usb-storage",
                "openssh-sftp-server",
                "etherwake", "luasocket",
            ],
            update=True
        )

    files.download(
        name="Download default .tmux.conf",
        src="https://raw.githubusercontent.com/inducer/config-and-scripts/refs/heads/main/dotfiles/.tmux.conf",
        dest="/root/.tmux.conf",
    )


@dataclass(frozen=True, kw_only=True)
class DebianEximConfig:
    config_type: Literal["internet", "local", "smarthost", "satellite", "none"]
    other_hostnames: list[str] = field(default_factory=list)
    local_interfaces: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    read_host: str = ""
    relay_domains: list[str] = field(default_factory=list)
    relay_nets: list[str] = field(default_factory=list)
    smarthosts: list[str] = field(default_factory=list)
    use_split_config: bool = False
    hide_mailname: bool = False
    mailname_in_oh: bool = True
    local_delivery: Literal["mail_spool", "maildir_home"]


@deploy("Install exim4 config")
def deploy_exim4_config():
    if not hasattr(host.data, "exim4_config"):
        return

    config = host.data.exim4_config
    assert isinstance(config, DebianEximConfig)
    conf_content = render_template(
        "update-exim4.conf.conf.jinja",
        module_name=MY_MODULE,
        template_vars={
            "config": config,
        })
    config_change_op = files.put(
        name="Update config",
        dest="/etc/exim4/update-exim4.conf.conf",
        src=BytesIO(conf_content.encode()),
    )
    aliases_content = render_template(
        "aliases.jinja",
        module_name=MY_MODULE,
        template_vars={
        })
    aliases_change_op = files.put(
        name="Update aliases",
        dest="/etc/aliases",
        src=BytesIO(aliases_content.encode()),
    )
    server.shell(
        name="Update config and restart",
        commands=[
            "update-exim4.conf",
            "systemctl restart exim4"
            ],
        _if=lambda: config_change_op.did_change() or aliases_change_op.did_change(),
    )


@dataclass(frozen=True, kw_only=True)
class UnattendedUpgradesConfig:
    update_non_security: bool = False
    auto_reboot: bool = False
    allow_testing: bool = False


@deploy("Deploy unattended-upgrades")
def deploy_unattended_upgrades():
    # https://linuxcapable.com/how-to-configure-unattended-upgrades-on-debian-linux/
    # zless /usr/share/doc/unattended-upgrades/README.md.gz
    if not hasattr(host.data, "unattended_upgrades_config"):
        return
    config = host.data.unattended_upgrades_config
    assert isinstance(config, UnattendedUpgradesConfig)

    apt.packages(
        packages=["unattended-upgrades"],
        present=True,
    )

    if host.get_fact(LinuxName) != "Debian":
        raise ValueError("cannot configure unattended-upgrades for non-Debian host")

    conf_content = render_template(
        "unattended-upgrades.jinja",
        module_name=MY_MODULE,
        template_vars={
            "config": config,
        })
    files.put(
        name="Update config",
        dest="/etc/apt/apt.conf.d/50unattended-upgrades",
        src=BytesIO(conf_content.encode()),
    )


@dataclass(frozen=True, kw_only=True)
class OtelcolWebPageCheck:
    """Check the final HTTP response for a 200-399 status and a literal substring.

    The identifier names the receiver and must be unique within an OtelcolConfig.
    """

    identifier: str
    url: str
    expected_text: str
    collection_interval: str = "60s"
    timeout: str = "10s"

    def __post_init__(self):
        from re import fullmatch
        from urllib.parse import urlsplit

        if not fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", self.identifier):
            raise ValueError(
                "web page check identifier must start with an ASCII letter or digit "
                "and contain only ASCII letters, digits, underscores, dots, or hyphens")
        parsed_url = urlsplit(self.url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
            raise ValueError("web page check URL must be an absolute HTTP(S) URL")
        if not self.expected_text:
            raise ValueError("web page check expected_text must not be empty")


@dataclass(frozen=True, kw_only=True)
class OtelcolConfig:
    token_id: str
    stream_name: str
    web_page_checks: list[OtelcolWebPageCheck] = field(default_factory=list)

    def __post_init__(self):
        identifiers: set[str] = set()
        for check in self.web_page_checks:
            if check.identifier in identifiers:
                raise ValueError(f"duplicate web page check identifier: {check.identifier!r}")
            identifiers.add(check.identifier)


@deploy("Deploy OpenTelemetry Collector")
def deploy_opentelemetry_collector():
    if not hasattr(host.data, "otelcol_config"):
        return
    config = host.data.otelcol_config
    assert isinstance(config, OtelcolConfig)

    version = "0.163.1"
    deb_version = parse_debian_version(version)

    from base64 import b64encode
    token = b64encode(
        f"{get_bitwarden_username(config.token_id)}:{get_bitwarden_password(config.token_id)}"
        .encode()).decode()

    pkg_name = "otelcol-contrib"
    pkg_status = host.get_fact(DebPackage, pkg_name)
    install_package = pkg_status is None or parse_debian_version(pkg_status["version"]) < deb_version
    if install_package:
        contrib_pkg_file = f"{pkg_name}_{version}_linux_{host_deb_arch()}.deb"
        base_url = f"https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v{version}/"
        apt.packages(packages=["curl"], present=True)

        server.shell(
            name="Download and install package",
            commands=[
                f"wcurl {base_url}{contrib_pkg_file}",
                f"dpkg -i {contrib_pkg_file}",
                f"rm -f {contrib_pkg_file}",
                ],
            _chdir="/root",
        )
    conf_content = render_template(
        "otelcol-config.yaml.jinja",
        module_name=MY_MODULE,
        template_vars={
            "config": config,
            "token": token,
        })
    conf_install = files.put(
        name="Update config",
        dest="/etc/otelcol-contrib/config.yaml",
        src=BytesIO(conf_content.encode()),
    )
    server.user(user="otelcol-contrib",
        groups=["systemd-journal"]
        )
    service_content = render_template(
        "otelcol-contrib.service.jinja",
        module_name=MY_MODULE,
        template_vars={
        })
    install_service(
        name="otelcol-contrib",
        content=service_content,
        restart_if=lambda: install_package or conf_install.did_change(),
    )


@dataclass(kw_only=True, frozen=True)
class GitlabRunnerDocker:
    image: str = "inducer/ci-base-image:latest"
    privileged: bool = False
    disable_entrypoint_overwrite: bool = False
    oom_kill_disable: bool = False
    disable_cache: bool = False
    shm_size: int = 0
    volumes: list[str] = field(default_factory=lambda: ["/cache"])

    def to_dict(self, *, runner_uid: int):
        result = asdict(self)
        result["host"] = f"unix:///run/user/{runner_uid}/podman/podman.sock"
        return result


@dataclass(kw_only=True, frozen=True)
class GitlabRunner:
    name: str
    token_id: str
    url: str = "https://gitlab.tiker.net"
    executor: Literal["shell", "docker"]
    docker: GitlabRunnerDocker | None = None

    def to_dict(self, runner_uid: int | None):
        result: dict[str, object] = {
            "name": self.name,
            "token": get_bitwarden_password(self.token_id),
            "url": self.url,
            "executor": self.executor,
        }
        if self.executor == "docker":
            assert self.docker is not None
            assert runner_uid is not None
            result["docker"] = self.docker.to_dict(runner_uid=runner_uid)
        else:
            assert self.docker is None

        return result


@dataclass(kw_only=True, frozen=True)
class GitlabRunnerConfig:
    concurrent: int
    check_interval: int = 60
    runners: list[GitlabRunner]

    def has_docker(self):
        return any(r.executor == "docker" for r in self.runners)

    def to_dict(self, *, runner_uid: int | None):
        return {
            "concurrent": self.concurrent,
            "check_interval": self.check_interval,
            "runners": [r.to_dict(runner_uid=runner_uid) for r in self.runners]
        }


@deploy("Deploy Gitlab runner")
def deploy_gitlab_runner():
    if not hasattr(host.data, "gitlab_runner_config"):
        return
    config = host.data.gitlab_runner_config
    assert isinstance(config, GitlabRunnerConfig)

    if host.get_fact(LinuxName) != "Debian":
        raise ValueError("Gitlab runner config requires Debian")

    server.shell(
        name="Add/enable Gitlab Runner repo",
        commands=[
            "extrepo enable gitlab_runner",
            "extrepo update gitlab_runner",
            ],
    )

    apt.packages(
        name="Install gitlab-runner",
        packages=["gitlab-runner"],
        update=True,
        present=True,
    )

    username = "gitlab-runner"
    users = host.get_fact(Users)
    runner_uid = cast("int", users[username]["uid"]) if username in users else None

    if config.has_docker():
        if runner_uid is None:
            raise ValueError("cannot set up docker, UID not known (rerun)")

        apt.packages(
            name="Install podman",
            packages=["podman"],
            present=True,
        )
        server.shell(
            name=f"Enable linger and podman for {username}",
            commands=[
                f"loginctl enable-linger {username}",
                f"systemctl --machine={username}@.host --user --now enable podman.socket",
            ],
        )
        allocate_subids(username)
        server.shell(
            name="Migrate podman subusers",
            commands=["su - gitlab-runner -c 'podman system migrate'"],
        )

    import tomli_w
    config_change_op = files.put(
        name="Write gitlab runner config",
        dest="/etc/gitlab-runner/config.toml",
        src=BytesIO(tomli_w.dumps(config.to_dict(runner_uid=runner_uid)).encode())
    )
    systemd.service(
        service="gitlab-runner",
        restarted=True,
        _if=config_change_op.did_change,
    )


def all():
    # mitigate_copyfail(_sudo=needs_sudo(host))
    # mitigate_dirtyfrag(_sudo=needs_sudo(host))
    install_sshd_config(_sudo=needs_sudo(host))
    install_apt_sources(_sudo=needs_sudo(host))
    install_default_packages(_sudo=needs_sudo(host))
    set_up_network_dhcp(_sudo=needs_sudo(host))
    deploy_nebula(_sudo=needs_sudo(host))
    deploy_restic_backup(_sudo=needs_sudo(host))
    deploy_exim4_config(_sudo=needs_sudo(host))
    deploy_unattended_upgrades(_sudo=needs_sudo(host))
    deploy_opentelemetry_collector(_sudo=needs_sudo(host))
    deploy_gitlab_runner(_sudo=needs_sudo(host))
