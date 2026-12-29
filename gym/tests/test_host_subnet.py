"""Route-text parsing for the guest subnet. No `ip`, no KVM."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from host import GUEST_SUBNET, devs_holding_subnet, require_guest_subnet_free


class TestGuestSubnet(unittest.TestCase):
    def test_empty_table_is_free(self) -> None:
        self.assertEqual(devs_holding_subnet(""), [])
        self.assertEqual(require_guest_subnet_free(""), GUEST_SUBNET)

    def test_via_route_names_the_bridge(self) -> None:
        text = "10.200.0.0/24 via 198.18.0.2 dev k7-br-other src 10.200.0.1\n"
        self.assertEqual(devs_holding_subnet(text), ["k7-br-other"])
        with self.assertRaises(RuntimeError) as caught:
            require_guest_subnet_free(text)
        self.assertIn("k7-br-other", str(caught.exception))
        self.assertIn(GUEST_SUBNET, str(caught.exception))

    def test_connected_route_names_the_bridge(self) -> None:
        text = (
            "10.200.0.0/24 dev k7-br-link proto kernel "
            "scope link src 10.200.0.1\n"
        )
        self.assertEqual(devs_holding_subnet(text), ["k7-br-link"])

    def test_several_holders_keep_order_and_drop_duplicates(self) -> None:
        text = (
            "10.200.0.0/24 via 198.18.0.2 dev k7-br-a src 10.200.0.1\n"
            "10.200.0.0/24 via 198.18.0.6 dev k7-br-b src 10.200.0.1\n"
            "10.200.0.0/24 via 198.18.0.2 dev k7-br-a src 10.200.0.1\n"
            "10.0.0.0/8 dev eth0 proto kernel scope link\n"
            "10.200.0.0/24 via 198.18.0.10\n"
        )
        self.assertEqual(devs_holding_subnet(text), ["k7-br-a", "k7-br-b"])
        with self.assertRaises(RuntimeError) as caught:
            require_guest_subnet_free(text)
        self.assertIn("k7-br-a, k7-br-b", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
