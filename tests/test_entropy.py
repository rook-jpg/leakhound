"""Tests for the entropy helpers."""

import unittest

from leakhound import entropy


class ShannonEntropyTests(unittest.TestCase):
    def test_empty_string_is_zero(self):
        self.assertEqual(entropy.shannon_entropy(""), 0.0)

    def test_single_repeated_character_is_zero(self):
        self.assertEqual(entropy.shannon_entropy("aaaaaaa"), 0.0)

    def test_two_symbols_of_equal_count_is_one_bit(self):
        self.assertAlmostEqual(entropy.shannon_entropy("abababab"), 1.0, places=6)

    def test_random_base64_scores_higher_than_prose(self):
        randomish = "Zx9Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0k"
        prose = "the quick brown fox jumps over the lazy dog"
        self.assertGreater(
            entropy.shannon_entropy(randomish), entropy.shannon_entropy(prose)
        )


class PlaceholderTests(unittest.TestCase):
    def test_documented_placeholders_are_detected(self):
        for value in (
            "your_api_key_here",
            "changeme",
            "AKIAIOSFODNN7EXAMPLE",
            "xxxxxxxxxxxx",
            "<insert-token>",
            "${API_TOKEN}",
            "process.env.SECRET",
            "a" * 30,
        ):
            self.assertTrue(entropy.is_placeholder(value), value)

    def test_real_looking_values_are_not_placeholders(self):
        for value in (
            "Zx9Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0k",
            "wJalrXUtnFEMI9K7MDENGbPxRfiCYq3vTb1sQ",
        ):
            self.assertFalse(entropy.is_placeholder(value), value)


class LooksRandomTests(unittest.TestCase):
    def test_short_values_are_rejected(self):
        self.assertFalse(entropy.looks_random("Zx9Kq2LmP4nR7tW1"))

    def test_prose_is_rejected(self):
        self.assertFalse(
            entropy.looks_random("this is a normal sentence of english text here")
        )

    def test_random_base64_is_accepted(self):
        self.assertTrue(
            entropy.looks_random("Zx9Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0k")
        )

    def test_mixed_classes(self):
        self.assertTrue(entropy.has_mixed_classes("Zx9Kq2Lm"))
        self.assertFalse(entropy.has_mixed_classes("zx9kq2lm"))
        self.assertFalse(entropy.has_mixed_classes("ZX9KQ2LM"))
        self.assertFalse(entropy.has_mixed_classes("ZxKqLmNp"))


class RedactTests(unittest.TestCase):
    def test_keeps_short_prefix_and_suffix(self):
        masked = entropy.redact("AKIAQ7Z2XWPLMN4RTUVB")
        self.assertTrue(masked.startswith("AKIA"))
        self.assertTrue(masked.endswith("VB"))
        self.assertIn("*", masked)
        self.assertNotIn("Q7Z2XWPLMN4RTUV", masked)

    def test_short_value_is_fully_masked(self):
        self.assertEqual(entropy.redact("short"), "*****")

    def test_empty_value(self):
        self.assertEqual(entropy.redact(""), "")

    def test_common_prefix(self):
        self.assertEqual(
            entropy.common_prefix(["abcdef1", "abcdef2", "abcxyz"]), "abc"
        )
        self.assertEqual(entropy.common_prefix([]), "")


if __name__ == "__main__":
    unittest.main()
