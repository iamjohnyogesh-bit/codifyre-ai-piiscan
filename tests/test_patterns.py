"""Tests for the detectors, their validators and their masks."""

import unittest

from piiscan.patterns import (
    DEFAULT_KINDS,
    DETECTORS,
    detectors_for,
    luhn,
    mask_card,
    mask_email,
    mask_phone,
    mask_ssn,
    valid_card,
    valid_email,
    valid_phone,
    valid_ssn,
)


class LuhnTests(unittest.TestCase):
    def test_known_valid_numbers(self):
        self.assertTrue(luhn("4111111111111111"))
        self.assertTrue(luhn("4242424242424242"))
        self.assertTrue(luhn("5555555555554444"))

    def test_invalid_number(self):
        self.assertFalse(luhn("4111111111111112"))
        self.assertFalse(luhn("123456789012"))

    def test_too_short(self):
        self.assertFalse(luhn("411111"))


class ValidatorTests(unittest.TestCase):
    def test_ssn(self):
        self.assertTrue(valid_ssn("123-45-6789"))
        self.assertFalse(valid_ssn("000-45-6789"))  # area 000
        self.assertFalse(valid_ssn("666-45-6789"))  # area 666
        self.assertFalse(valid_ssn("900-45-6789"))  # area 9xx
        self.assertFalse(valid_ssn("123-00-6789"))  # group 00
        self.assertFalse(valid_ssn("123-45-0000"))  # serial 0000

    def test_phone(self):
        self.assertTrue(valid_phone("(415) 555-0142"))
        self.assertTrue(valid_phone("415-555-0142"))
        self.assertTrue(valid_phone("+1 415 555 0142"))
        self.assertFalse(valid_phone("015-555-0142"))  # area cannot start with 0
        self.assertFalse(valid_phone("415-055-0142"))  # exchange cannot start with 0
        self.assertFalse(valid_phone("111-111-1111"))  # not a real pattern

    def test_email(self):
        self.assertTrue(valid_email("ada.lovelace@example.com"))
        self.assertFalse(valid_email(".ada@example.com"))
        self.assertFalse(valid_email("ada@example"))
        self.assertFalse(valid_email("ada..lovelace@example.com"))

    def test_card(self):
        self.assertTrue(valid_card("4111 1111 1111 1111"))
        self.assertTrue(valid_card("4111-1111-1111-1111"))
        self.assertFalse(valid_card("4111 1111 1111 1112"))
        self.assertFalse(valid_card("1111 1111 1111 1111"))  # same digit repeated


class MaskTests(unittest.TestCase):
    def test_masks_hide_the_value(self):
        self.assertEqual(mask_ssn("123-45-6789"), "***-**-6789")
        self.assertEqual(mask_phone("(415) 555-0142"), "***-***-0142")
        self.assertEqual(mask_email("ada.lovelace@example.com"), "a***@example.com")
        self.assertEqual(mask_card("4111 1111 1111 1111"), "**** **** **** 1111")

    def test_masks_never_keep_the_whole_value(self):
        for value, masked in (
            ("123-45-6789", mask_ssn("123-45-6789")),
            ("(415) 555-0142", mask_phone("(415) 555-0142")),
            ("ada@example.com", mask_email("ada@example.com")),
            ("4111 1111 1111 1111", mask_card("4111 1111 1111 1111")),
        ):
            self.assertNotEqual(value, masked)
            self.assertNotIn(value, masked)


class DetectorTests(unittest.TestCase):
    def test_finds_and_masks(self):
        line = "ssn 123-45-6789 and mail ada@example.com"
        ssn = DETECTORS["ssn"].matches(line)
        email = DETECTORS["email"].matches(line)
        self.assertEqual(len(ssn), 1)
        self.assertEqual(ssn[0][2], "***-**-6789")
        self.assertEqual(email[0][2], "a***@example.com")

    def test_rejects_invalid_ssn_in_text(self):
        self.assertEqual(DETECTORS["ssn"].matches("000-00-0000"), [])

    def test_card_needs_a_valid_checksum(self):
        self.assertEqual(DETECTORS["card"].matches("order 1234 5678 9012 3456"), [])

    def test_detectors_for_default_order(self):
        kinds = [detector.kind for detector in detectors_for()]
        self.assertEqual(tuple(kinds), DEFAULT_KINDS)

    def test_detectors_for_subset(self):
        kinds = [detector.kind for detector in detectors_for(["ssn", "email"])]
        self.assertEqual(kinds, ["email", "ssn"])

    def test_detectors_for_unknown(self):
        with self.assertRaises(ValueError):
            detectors_for(["passport"])
        with self.assertRaises(ValueError):
            detectors_for([])


if __name__ == "__main__":
    unittest.main()
