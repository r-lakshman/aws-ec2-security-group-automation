
import unittest
from unittest.mock import patch, MagicMock

from botocore.exceptions import ClientError

from src.update_security_group import (
    get_public_ip,
    get_ssh_client_ip,
    get_security_group,
    check_ip_in_security_group,
    add_ssh_rule,
    update_ssh_rule,
    remove_stale_ssh_rules,
)


# ==========================================
# TEST PUBLIC IP DETECTION
# ==========================================

class TestPublicIPDetection(unittest.TestCase):

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_success(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b"157.50.178.203"

        mock_urlopen.return_value.__enter__.return_value = mock_response

        result = get_public_ip()

        self.assertEqual(result, "157.50.178.203")

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_invalid_ip(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b"invalid-ip"

        mock_urlopen.return_value.__enter__.return_value = mock_response

        with self.assertRaises(RuntimeError):
            get_public_ip()

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_connection_error(self, mock_urlopen):
        mock_urlopen.side_effect = TimeoutError(
            "Connection timed out"
        )

        with self.assertRaises(RuntimeError):
            get_public_ip()

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_rejects_private_ip(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b"10.0.0.1"

        mock_urlopen.return_value.__enter__.return_value = mock_response

        with self.assertRaises(RuntimeError):
            get_public_ip()


class TestSSHClientIPDetection(unittest.TestCase):

    @patch.dict(
        "src.update_security_group.os.environ",
        {"SSH_CONNECTION": "157.50.178.203 10.0.0.1 22 1234"},
        clear=True
    )
    def test_get_ssh_client_ip_accepts_public_ip(self):
        from src.update_security_group import get_ssh_client_ip

        self.assertEqual(
            get_ssh_client_ip(),
            "157.50.178.203"
        )

    @patch.dict(
        "src.update_security_group.os.environ",
        {"SSH_CONNECTION": "10.0.0.1 10.0.0.2 22 1234"},
        clear=True
    )
    def test_get_ssh_client_ip_rejects_private_ip(self):
        from src.update_security_group import get_ssh_client_ip

        self.assertIsNone(get_ssh_client_ip())


# ==========================================
# TEST SECURITY GROUP RETRIEVAL
# ==========================================

class TestSecurityGroupRetrieval(unittest.TestCase):

    def setUp(self):
        config_patcher = patch(
            "src.update_security_group.load_config",
            return_value={
                "aws_region": "ap-south-2",
                "security_group_id": "sg-test123"
            }
        )
        config_patcher.start()
        self.addCleanup(config_patcher.stop)

    @patch("src.update_security_group.get_ec2_client")
    def test_get_security_group_success(self, mock_get_ec2_client):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        expected_group = {
            "GroupId": "sg-test123",
            "IpPermissions": []
        }

        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [expected_group]
        }

        result = get_security_group()

        self.assertEqual(result, expected_group)

        mock_ec2.describe_security_groups.assert_called_once()

    @patch("src.update_security_group.get_ec2_client")
    def test_get_security_group_aws_error(self, mock_get_ec2_client):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        mock_ec2.describe_security_groups.side_effect = ClientError(
            {
                "Error": {
                    "Code": "UnauthorizedOperation",
                    "Message": "Access denied"
                }
            },
            "DescribeSecurityGroups"
        )

        with self.assertRaises(RuntimeError):
            get_security_group()


# ==========================================
# TEST SSH RULE DETECTION
# ==========================================

class TestSSHRuleDetection(unittest.TestCase):

    def setUp(self):

        self.security_group = {
            "GroupId": "sg-test123",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [
                        {
                            "CidrIp": "157.50.178.203/32"
                        }
                    ]
                }
            ]
        }

    def test_existing_ssh_rule(self):

        result = check_ip_in_security_group(
            self.security_group,
            "157.50.178.203"
        )

        self.assertTrue(result)

    def test_missing_ssh_rule(self):

        result = check_ip_in_security_group(
            self.security_group,
            "18.61.83.204"
        )

        self.assertFalse(result)

    def test_non_ssh_rule_does_not_match(self):

        group = {
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [
                        {
                            "CidrIp": "157.50.178.203/32"
                        }
                    ]
                }
            ]
        }

        result = check_ip_in_security_group(
            group,
            "157.50.178.203"
        )

        self.assertFalse(result)


# ==========================================
# TEST SSH RULE ADDITION
# ==========================================

class TestSSHRuleAddition(unittest.TestCase):

    @patch("src.update_security_group.get_ec2_client")
    def test_add_ssh_rule_success(self, mock_get_ec2_client):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        add_ssh_rule(
            "sg-test123",
            "157.50.178.203"
        )

        mock_ec2.authorize_security_group_ingress.assert_called_once()

        call_args = (
            mock_ec2.authorize_security_group_ingress.call_args
        )

        cidr = (
            call_args.kwargs["IpPermissions"][0]
            ["IpRanges"][0]["CidrIp"]
        )

        self.assertEqual(cidr, "157.50.178.203/32")

    @patch("src.update_security_group.get_ec2_client")
    def test_add_duplicate_ssh_rule(self, mock_get_ec2_client):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        mock_ec2.authorize_security_group_ingress.side_effect = ClientError(
            {
                "Error": {
                    "Code": "InvalidPermission.Duplicate",
                    "Message": "Rule already exists"
                }
            },
            "AuthorizeSecurityGroupIngress"
        )

        result = add_ssh_rule(
            "sg-test123",
            "157.50.178.203"
        )

        self.assertIsNone(result)


# ==========================================
# TEST SSH AUTOMATION
# ==========================================

class TestSSHAutomation(unittest.TestCase):

    @patch("src.update_security_group.add_ssh_rule")
    def test_update_when_ip_already_authorized(self, mock_add):

        security_group = {
            "GroupId": "sg-test123",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [
                        {
                            "CidrIp": "157.50.178.203/32"
                        }
                    ]
                }
            ]
        }

        update_ssh_rule(
            security_group,
            "157.50.178.203"
        )

        mock_add.assert_not_called()

    @patch("src.update_security_group.add_ssh_rule")
    def test_update_when_ip_not_authorized(self, mock_add):

        security_group = {
            "GroupId": "sg-test123",
            "IpPermissions": []
        }

        update_ssh_rule(
            security_group,
            "157.50.178.203"
        )

        mock_add.assert_called_once_with(
            "sg-test123",
            "157.50.178.203"
        )


# ==========================================
# TEST PROJECT-MANAGED SSH RULE CLEANUP
# ==========================================

class TestStaleSSHRuleCleanup(unittest.TestCase):

    def setUp(self):

        self.security_group = {
            "GroupId": "sg-test12345678",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [
                        {
                            "CidrIp": "152.57.4.183/32",
                            "Description": (
                                "Managed-By: AWS-EC2-IP-Automation"
                            )
                        },
                        {
                            "CidrIp": "18.61.83.204/32",
                            "Description": (
                                "Managed-By: AWS-EC2-IP-Automation"
                            )
                        },
                        {
                            "CidrIp": "10.10.10.10/32",
                            "Description": "Manual SSH access"
                        }
                    ]
                }
            ]
        }

    @patch("src.update_security_group.get_ec2_client")
    def test_remove_stale_rule_and_preserve_current_ip(
        self,
        mock_get_ec2_client
    ):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        remove_stale_ssh_rules(
            self.security_group,
            "152.57.4.183"
        )

        mock_ec2.revoke_security_group_ingress.assert_called_once()

        revoke_call = (
            mock_ec2.revoke_security_group_ingress.call_args
        )

        revoked_cidr = (
            revoke_call.kwargs["IpPermissions"][0]
            ["IpRanges"][0]["CidrIp"]
        )

        self.assertEqual(
            revoked_cidr,
            "18.61.83.204/32"
        )

    @patch("src.update_security_group.get_ec2_client")
    def test_no_stale_rules(self, mock_get_ec2_client):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        self.security_group["IpPermissions"][0]["IpRanges"] = [
            {
                "CidrIp": "152.57.4.183/32",
                "Description": (
                    "Managed-By: AWS-EC2-IP-Automation"
                )
            }
        ]

        remove_stale_ssh_rules(
            self.security_group,
            "152.57.4.183"
        )

        mock_ec2.revoke_security_group_ingress.assert_not_called()

    @patch("src.update_security_group.get_ec2_client")
    def test_preserve_manually_created_rule(
        self,
        mock_get_ec2_client
    ):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        self.security_group["IpPermissions"][0]["IpRanges"] = [
            {
                "CidrIp": "10.10.10.10/32",
                "Description": "Manual SSH access"
            }
        ]

        remove_stale_ssh_rules(
            self.security_group,
            "152.57.4.183"
        )

        mock_ec2.revoke_security_group_ingress.assert_not_called()

    @patch("src.update_security_group.get_ec2_client")
    def test_aws_permission_error_during_cleanup(
        self,
        mock_get_ec2_client
    ):

        mock_ec2 = MagicMock()
        mock_get_ec2_client.return_value = mock_ec2

        mock_ec2.revoke_security_group_ingress.side_effect = ClientError(
            {
                "Error": {
                    "Code": "UnauthorizedOperation",
                    "Message": "Access denied"
                }
            },
            "RevokeSecurityGroupIngress"
        )

        with self.assertRaises(RuntimeError):
            remove_stale_ssh_rules(
                self.security_group,
                "152.57.4.183"
            )


if __name__ == "__main__":
    unittest.main()

