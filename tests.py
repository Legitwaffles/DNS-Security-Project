# Person B
import unittest
import time
import client 
import protocol
from cryptography.hazmat.primitives.asymmetric import rsa

class ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        cls.fingerprint = protocol.fingerprint(cls.key.public_key())

    def setUp(self):
        self.query = client.make_query("www.example.com")
        self.now = int(time.time())

    def signed_response(self, **changes):
        fields = self.query.copy()
        del fields["type"]
        fields.update(
            address="192.168.1.10",
            ttl=300,
            status=protocol.SUCCESS,
            inception=self.now - 5,
            expiration=self.now + 60,
            key_id=self.fingerprint,
        )
        fields.update(changes)

        return dict(
            fields,
            type="DNS_RESPONSE",
            public_key=protocol.public_key_to_b64(self.key.public_key()),
            signature=protocol.sign(self.key, protocol.build_canonical(fields)),
        )

    def test_accepts_valid_response(self):
        result = client.validate_response(
            self.query, self.signed_response(), self.fingerprint
        )
        self.assertEqual(result, (True, "OK"))

    def test_rejects_invalid_signature(self):
        response = dict(self.signed_response(), signature="AAAA")
        ok, reason = client.validate_response(
            self.query, response, self.fingerprint
        )
        self.assertFalse(ok)
        self.assertIn("Invalid response signature", reason)

    def test_rejects_changed_address(self):
        response = dict(self.signed_response(), address="192.0.2.10")
        ok, reason = client.validate_response(
            self.query, response, self.fingerprint
        )
        self.assertFalse(ok)
        self.assertIn("Invalid response signature", reason)

    def test_rejects_expired_response(self):
        response = self.signed_response(
            inception=self.now - 60,
            expiration=self.now - 1,
        )
        ok, reason = client.validate_response(
            self.query, response, self.fingerprint
        )
        self.assertFalse(ok)
        self.assertIn("validity window", reason)

    def test_rejects_changed_record_name(self):
        response = dict(self.signed_response(), name="mail.example.com")
        ok, reason = client.validate_response(
            self.query, response, self.fingerprint
        )
        self.assertFalse(ok)
        self.assertIn("Invalid response signature", reason)

    def test_rejects_untrusted_key(self):
        ok, reason = client.validate_response(
            self.query, self.signed_response(), "0" * 64
        )
        self.assertFalse(ok)
        self.assertIn("trust anchor", reason)


if __name__ == "__main__":
    unittest.main()
