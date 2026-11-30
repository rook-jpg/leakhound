"""Rule coverage tests.

Samples are assembled from fragments so this repository never contains a
string that looks like a live credential. leakhound scans itself in CI and the
build stays green.
"""

import os
import tempfile
import unittest

from leakhound.rules import FILE_RULE_BY_ID, RULE_BY_ID, SAFE_FILENAMES, ALL_RULES
from leakhound.scanner import Scanner


def fit(value, length):
    """Repeat and truncate so a sample hits an exact expected length."""
    return (value * (length // max(len(value), 1) + 1))[:length]


ALNUM = "Zx9Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0k"


class ScanHelper(unittest.TestCase):
    def scan_text(self, filename, content, **kwargs):
        options = {"scan_entropy": False}
        options.update(kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, filename)
            parent = os.path.dirname(path)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(content)
            return Scanner(**options).scan_paths([tmp])

    def rule_ids(self, filename, content, **kwargs):
        return {finding.rule_id for finding in self.scan_text(filename, content, **kwargs).findings}


class PositiveSamples(ScanHelper):
    def assert_detects(self, rule_id, content, filename="config.py"):
        self.assertIn(rule_id, self.rule_ids(filename, content), content)

    def test_aws_access_key_id(self):
        self.assert_detects("aws-access-key-id", 'key = "' + "AKIA" + fit(ALNUM.upper(), 16) + '"')

    def test_aws_secret_access_key(self):
        self.assert_detects(
            "aws-secret-access-key",
            'aws_secret_access_key = "' + fit(ALNUM, 40) + '"',
        )

    def test_google_api_key(self):
        self.assert_detects("google-api-key", 'k = "' + "AIza" + fit(ALNUM, 35) + '"')

    def test_google_oauth_client_secret(self):
        self.assert_detects(
            "google-oauth-client-secret", 's = "' + "GOCSPX-" + fit(ALNUM, 28) + '"'
        )

    def test_github_token(self):
        self.assert_detects("github-token", 't = "' + "ghp" + "_" + fit(ALNUM, 36) + '"')

    def test_github_fine_grained_token(self):
        self.assert_detects(
            "github-fine-grained-token",
            't = "' + "github_pat" + "_" + fit(ALNUM, 70) + '"',
        )

    def test_gitlab_token(self):
        self.assert_detects("gitlab-token", 't = "' + "glpat-" + fit(ALNUM, 22) + '"')

    def test_npm_token(self):
        self.assert_detects("npm-token", 't = "' + "npm" + "_" + fit(ALNUM, 36) + '"')

    def test_stripe_secret_key(self):
        self.assert_detects(
            "stripe-secret-key", 't = "' + "sk_live" + "_" + fit(ALNUM, 24) + '"'
        )

    def test_sendgrid_api_key(self):
        self.assert_detects(
            "sendgrid-api-key",
            'k = "' + "SG." + fit(ALNUM, 22) + "." + fit(ALNUM, 43) + '"',
        )

    def test_slack_token(self):
        self.assert_detects(
            "slack-token", 't = "' + "xoxb-" + "2847561920-2847561921-" + fit(ALNUM, 24) + '"'
        )

    def test_slack_webhook(self):
        self.assert_detects(
            "slack-webhook",
            'u = "https://hooks.slack.com/services/T024BE7LD/B024BE7LD/' + fit(ALNUM, 24) + '"',
        )

    def test_discord_webhook(self):
        self.assert_detects(
            "discord-webhook",
            'u = "https://discord.com/api/webhooks/123456789/' + fit(ALNUM, 30) + '"',
        )

    def test_telegram_bot_token(self):
        self.assert_detects(
            "telegram-bot-token", 't = "' + "123456789:" + fit(ALNUM, 35) + '"'
        )

    def test_openai_api_key(self):
        self.assert_detects("openai-api-key", 'k = "' + "sk-" + fit(ALNUM, 32) + '"')

    def test_anthropic_api_key(self):
        self.assert_detects(
            "anthropic-api-key", 'k = "' + "sk-ant-" + fit(ALNUM, 32) + '"'
        )

    def test_huggingface_token(self):
        self.assert_detects(
            "huggingface-token", 't = "' + "hf" + "_" + fit(ALNUM, 36) + '"'
        )

    def test_vault_token(self):
        self.assert_detects(
            "hashicorp-vault-token", 't = "' + "hvs." + fit(ALNUM, 26) + '"'
        )

    def test_digitalocean_token(self):
        self.assert_detects(
            "digitalocean-token",
            't = "' + "dop_v1" + "_" + fit("a1b2c3d4e5f6", 64) + '"',
        )

    def test_private_key_block(self):
        self.assert_detects(
            "private-key-block",
            "-----BEGIN RSA " + "PRIVATE KEY-----\nbody\n-----END RSA PRIVATE KEY-----\n",
            filename="server.pem",
        )

    def test_jwt(self):
        self.assert_detects(
            "jwt",
            't = "' + "eyJ" + fit(ALNUM, 20) + "." + fit(ALNUM, 20) + "." + fit(ALNUM, 20) + '"',
        )

    def test_basic_auth_url(self):
        self.assert_detects(
            "basic-auth-url",
            'u = "https://deploy:' + fit("Kq2LmP4nR7", 12) + '@git.internal/repo.git"',
        )

    def test_database_url_with_password(self):
        self.assert_detects(
            "database-url-with-password",
            'u = "postgresql://admin:' + fit("Kq2LmP4nR7", 12) + '@db.internal:5432/app"',
        )

    def test_generic_secret_assignment(self):
        self.assert_detects(
            "generic-secret-assignment", 'client_secret = "' + fit(ALNUM, 32) + '"'
        )

    def test_generic_secret_assignment_unquoted(self):
        self.assert_detects(
            "generic-secret-assignment-unquoted",
            "DB_PASSWORD=" + fit("Kq2LmP4nR7", 16) + "\n",
            filename="settings.env",
        )

    def test_azure_storage_key(self):
        self.assert_detects(
            "azure-storage-account-key",
            "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey="
            + fit("Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0kA9sX4z", 88)
            + ";EndpointSuffix=core.windows.net",
        )

    def test_heroku_api_key(self):
        self.assert_detects(
            "heroku-api-key",
            'heroku_api_key = "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"',
        )


class FileRules(ScanHelper):
    def test_dotenv_is_flagged(self):
        self.assertIn("file-dotenv", self.rule_ids(".env", "A=1\n"))

    def test_dotenv_variant_is_flagged(self):
        self.assertIn("file-dotenv", self.rule_ids(".env.local", "A=1\n"))

    def test_dotenv_example_is_allowed(self):
        self.assertEqual(self.rule_ids(".env.example", "A=1\n"), set())

    def test_all_safe_filenames_are_allowed(self):
        for name in SAFE_FILENAMES:
            self.assertEqual(self.rule_ids(name, "A=1\n"), set(), name)

    def test_ssh_private_key_is_flagged(self):
        self.assertIn("file-ssh-private-key", self.rule_ids("id_rsa", "x\n"))

    def test_public_ssh_key_is_allowed(self):
        self.assertEqual(self.rule_ids("id_rsa.pub", "ssh-rsa AAAAB3\n"), set())

    def test_service_account_file_is_flagged(self):
        self.assertIn(
            "file-service-account", self.rule_ids("service-account-prod.json", "{}\n")
        )


class NegativeSamples(ScanHelper):
    def test_documented_aws_example_key(self):
        self.assertEqual(
            self.rule_ids("config.py", 'k = "AKIA' + "IOSFODNN7EXAMPLE" + '"\n'), set()
        )

    def test_environment_lookup_is_not_a_secret(self):
        content = 'TOKEN = os.environ.get("API_TOKEN")\nSECRET = process.env.API_KEY\n'
        self.assertEqual(self.rule_ids("config.js", content), set())

    def test_placeholder_assignments(self):
        content = (
            'api_key = "your_api_key_here"\n'
            'password = "changeme"\n'
            'token = "<insert-token>"\n'
        )
        self.assertEqual(self.rule_ids("config.py", content), set())

    def test_plain_prose_and_code(self):
        content = (
            "def authenticate(user, password):\n"
            "    return check(user, password)\n"
            "\n"
            "description = 'This module handles authentication.'\n"
        )
        self.assertEqual(self.rule_ids("auth.py", content), set())

    def test_short_values_are_ignored(self):
        self.assertEqual(self.rule_ids("config.py", 'api_key = "abc12"\n'), set())


class RuleMetadata(unittest.TestCase):
    def test_rule_ids_are_unique(self):
        ids = [rule.id for rule in ALL_RULES] + list(FILE_RULE_BY_ID)
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_rule_has_a_confidence(self):
        for rule in list(ALL_RULES) + list(FILE_RULE_BY_ID.values()):
            self.assertIn(rule.confidence, ("high", "medium", "low"), rule.id)

    def test_rule_lookup_matches(self):
        self.assertEqual(RULE_BY_ID["github-token"].confidence, "high")


if __name__ == "__main__":
    unittest.main()
