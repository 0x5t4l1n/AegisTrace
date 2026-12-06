import unittest

from aegistrace.collectors.updates import package_updates


class UpdateTests(unittest.TestCase):
    def test_apt_distinguishes_available_updates(self):
        output = ("Inst openssl [1] (2 Debian-Security:stable-security [amd64])\n"
                  "Inst bash [1] (2 Debian:stable [amd64])")
        self.assertEqual(package_updates("apt", lambda *_: output), (2, 1))

    def test_dnf_cached_advisories(self):
        def run(*args):
            return ("FEDORA-2026-test Important/Sec openssl-1.fc44.x86_64" if "updateinfo" in args
                    else "openssl.x86_64\nbash.x86_64")
        self.assertEqual(package_updates("dnf", run), (2, 1))

    def test_dnf_without_advisories_is_unknown(self):
        self.assertEqual(package_updates("dnf", lambda *_: ""), (0, None))

    def test_pacman_general_only(self):
        self.assertEqual(package_updates("pacman", lambda *_: "curl 1 -> 2"), (1, None))
        self.assertEqual(package_updates("pacman", lambda *_: None), (None, None))

    def test_no_update_source(self):
        self.assertEqual(package_updates("apt", lambda *_: None), (None, None))
        self.assertEqual(package_updates("unknown", lambda *_: ""), (None, None))

    def test_unconfigured_apt_security_metadata_is_unknown(self):
        self.assertEqual(package_updates("apt", lambda *_: ""), (0, None))

    def test_apt_security_metadata_can_establish_zero(self):
        def run(*args):
            return "release a=stable-security" if args[0] == "apt-cache" else ""
        self.assertEqual(package_updates("apt", run), (0, 0))
