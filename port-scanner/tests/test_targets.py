import socket

import pytest

from portscan.targets import (
    MAX_HOSTS,
    AuthorizationError,
    TargetError,
    expand_targets,
    is_authorized_by_default,
    parse_ports,
)


class TestParsePorts:
    def test_single_list_and_range(self):
        assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]

    def test_deduplicates_and_sorts(self):
        assert parse_ports("443, 80,80 ,1-3") == [1, 2, 3, 80, 443]

    @pytest.mark.parametrize("spec", ["", " ", "0", "65536", "abc", "10-5", "1-x", ","])
    def test_rejects_bad_specs(self, spec):
        with pytest.raises(TargetError):
            parse_ports(spec)

    def test_full_range(self):
        assert len(parse_ports("1-65535")) == 65535


class TestAuthorization:
    @pytest.mark.parametrize(
        "address", ["127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.1", "::1", "fd00::1", "169.254.1.1"]
    )
    def test_private_and_loopback_allowed(self, address):
        assert is_authorized_by_default(address)

    @pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
    def test_public_not_allowed(self, address):
        assert not is_authorized_by_default(address)

    def test_public_target_refused_without_flag(self):
        with pytest.raises(AuthorizationError, match="--i-have-permission"):
            expand_targets(["8.8.8.8"])

    def test_public_target_allowed_with_flag(self):
        targets = expand_targets(["8.8.8.8"], allow_public=True)
        assert [t.address for t in targets] == ["8.8.8.8"]

    def test_hostname_resolving_to_public_is_refused(self):
        def fake_resolver(host, port, type=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

        with pytest.raises(AuthorizationError):
            expand_targets(["example.test"], resolver=fake_resolver)


class TestExpandTargets:
    def test_ip(self):
        [t] = expand_targets(["127.0.0.1"])
        assert (t.name, t.address) == ("127.0.0.1", "127.0.0.1")

    def test_cidr(self):
        targets = expand_targets(["192.168.10.0/30"])
        assert [t.address for t in targets] == ["192.168.10.1", "192.168.10.2"]

    def test_single_host_cidr(self):
        assert [t.address for t in expand_targets(["10.0.0.7/32"])] == ["10.0.0.7"]

    def test_deduplicates(self):
        assert len(expand_targets(["127.0.0.1", "127.0.0.1"])) == 1

    def test_hostname_prefers_ipv4(self):
        def fake_resolver(host, port, type=0):
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            ]

        [t] = expand_targets(["myhost"], resolver=fake_resolver)
        assert (t.name, t.address) == ("myhost", "127.0.0.1")

    def test_unresolvable(self):
        def fake_resolver(host, port, type=0):
            raise socket.gaierror("nope")

        with pytest.raises(TargetError, match="could not resolve"):
            expand_targets(["nowhere.invalid"], resolver=fake_resolver)

    def test_too_large_cidr(self):
        with pytest.raises(TargetError, match="too many"):
            expand_targets(["10.0.0.0/16"])

    def test_host_limit_across_specs(self):
        with pytest.raises(TargetError, match="too many"):
            expand_targets([f"10.0.{i}.0/24" for i in range(3)])
        assert MAX_HOSTS == 256

    def test_invalid_cidr(self):
        with pytest.raises(TargetError):
            expand_targets(["10.0.0.0/99"])

    def test_empty(self):
        with pytest.raises(TargetError):
            expand_targets(["  "])
