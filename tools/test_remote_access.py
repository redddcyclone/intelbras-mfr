"""Unit tests for short-lived remote actor correlation."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest

package = ModuleType("intelbras_mfr")
package.__path__ = [str(Path(__file__).resolve().parents[1] / "custom_components/intelbras_mfr")]
sys.modules[package.__name__] = package
from intelbras_mfr.remote_access import remember, actor_for
from intelbras_mfr.access_classifier import classify, history_description
from intelbras_mfr.notification_text import text


class Router:
    def __init__(self, ticket):
        self.ticket = dict(ticket)

    def verify_ticket(self, ticket):
        if self.ticket != ticket:
            raise ValueError("route changed")
        return ticket


class RemoteActorTests(unittest.TestCase):
    def setUp(self):
        self.at = datetime.now(timezone.utc)
        self.account = "a" * 32
        self.ticket = dict(ieee="0x0011223344556677", generation=0, session="test", topic="z2m/lock/set")
        self.ctx = dict(router=Router(self.ticket))
        self.token = remember(self.ctx, self.ticket, self.account, self.at)
        self.event = dict(event="access", method="remote", ieee_addr=self.ticket["ieee"],
                          remote_operation_id=self.token, observed_at=(self.at+timedelta(seconds=1)).isoformat())
        self.received = self.at+timedelta(seconds=2)

    def actor(self, **changes):
        return actor_for(self.ctx, dict(self.event, **changes), now=self.received)

    def test_exact_match_and_same_event_recovery(self):
        self.assertNotEqual(self.token, self.account)
        self.assertEqual(self.actor(), self.account)
        self.assertEqual(self.actor(), self.account)
        self.assertIsNone(self.actor(observed_at=self.received.isoformat()))

    def test_no_time_only_attribution(self):
        self.assertIsNone(self.actor(remote_operation_id=None))
        self.assertIsNone(self.actor(remote_operation_id="b"*32))

    def test_wrong_route_or_method(self):
        self.assertIsNone(self.actor(method="fingerprint"))
        self.assertIsNone(self.actor(ieee_addr="0x0011223344556678"))
        self.ctx["router"].ticket["generation"] += 1
        self.assertIsNone(self.actor())

    def test_earlier_event_rejected(self):
        self.assertIsNone(self.actor(observed_at=(self.at-timedelta(seconds=1)).isoformat()))

    def test_expiry_and_restart(self):
        self.assertIsNone(actor_for(self.ctx, self.event, now=self.at+timedelta(seconds=61)))
        self.assertIsNone(actor_for(dict(router=Router(self.ticket)), self.event, now=self.received))

    def test_system_command_anonymous(self):
        self.assertIsNone(remember(self.ctx, self.ticket, None, self.at))

    def test_interleaved_intents(self):
        second = remember(self.ctx, self.ticket, "c"*32, self.at)
        self.assertEqual(self.actor(remote_operation_id=second), "c"*32)
        self.assertEqual(self.actor(), self.account)


class InsideOpeningPresentationTests(unittest.TestCase):
    def test_new_access_label(self):
        now = datetime.now(timezone.utc)
        ieee = "0x0011223344556677"
        decision, event, _ = classify(
            dict(event="access", method="inside", ieee_addr=ieee, observed_at=now.isoformat()),
            ieee, None, now=now,
        )
        self.assertEqual(decision["validation"], "ok")
        self.assertEqual(event["display_snapshot"], "Porta aberta por dentro")
        self.assertEqual(event["user_id"], 0)

    def test_legacy_history_labels_are_presentation_only(self):
        for label in ("Botão interno", "Fechadura aberta por dentro", "Porta aberta por dentro"):
            self.assertEqual(history_description("inside", label), "Porta aberta por dentro")
        self.assertEqual(history_description("fingerprint", "Fechadura aberta por dentro"),
                         "Fechadura aberta por dentro")
        self.assertEqual(history_description("inside", "Unexpected historical text"),
                         "Unexpected historical text")

    def test_notification_language(self):
        for language, expected in (("pt-BR", "Porta aberta por dentro"), ("en", "Door opened from inside")):
            hass = SimpleNamespace(config=SimpleNamespace(language=language))
            self.assertEqual(text(hass, "Porta aberta por dentro"), expected)
        self.assertEqual(text(SimpleNamespace(config=SimpleNamespace(language="en")),
                              "Fechadura aberta por dentro"), "Door opened from inside")


if __name__ == "__main__":
    unittest.main()
