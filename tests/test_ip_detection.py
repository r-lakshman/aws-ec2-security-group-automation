
import unittest
from unittest.mock import patch, MagicMock
from botocore.exceptions import ClientError

from src.update_security_group import (
    get_public_ip,
    get_security_group,
    check_ip_in_security_group,
    add_ssh_rule,
    update_ssh_rule,
    remove_stale_ssh_rules,
)


TEST_CONFIG = {
    "aws_region": "ap-south-2",
    "security_group_id": "sg-test123",
}


class TestPublicIPDetection(unittest.TestCase):

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_success(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b"157.50.178.203"
        mock_urlopen.return_value.__enter__.return_value = mock_response

        result = get_public_ip()

        self.assertEqual(result, "157.50.178.203")

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_connection_error(self, mock_urlopen):
        mock_urlopen.side_effect = OSError("Connection failed")

        with self.assertRaises(Exception):
            get_public_ip()

    @patch("src.update_security_group.urlopen")
    def test_get_public_ip_invalid_ip(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b"invalid-ip"
        mock_urlopen.return_value.__enter__.return_value = mock_response

        with self.assertRaises(Exception):
            get_public_ip()


class TestSecurityGroupRetrieval(unittest.TestCase):

    def setUp(self):
        self.config_patcher = patch(
            "src.update_security_group.load_config",
            return_value=TEST_CONFIG.copy(),
        )
        self.mock_load_config = self.config_patcher.start()
        self.addCleanup(self.config_patcher.stop)

    @patch("src.update_security_group.boto3.client")
    def test_get_security_group_success(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        expected_group = {
            "GroupId": "sg-test123",
            "IpPermissions": [],
        }

        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [expected_group]
        }

        result = get_security_group()

        self.assertEqual(result, expected_group)
        mock_ec2.describe_security_groups.assert_called_once()

    @patch("src.update_security_group.boto3.client")
    def test_get_security_group_aws_error(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        mock_ec2.describe_security_groups.side_effect = ClientError(
            {
                "Error": {
                    "Code": "UnauthorizedOperation",
                    "Message": "Access denied",
                }
            },
            "DescribeSecurityGroups",
        )

        with self.assertRaises(RuntimeError):
            get_security_group()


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
                        {"CidrIp": "157.50.178.203/32"}
                    ],
                }
            ],
        }

    def test_existing_ssh_rule(self):
        result = check_ip_in_security_group(
            self.security_group,
            "157.50.178.203",
        )

        self.assertTrue(result)

    def test_missing_ssh_rule(self):
        result = check_ip_in_security_group(
            self.security_group,
            "192.168.1.100",
        )

        self.assertFalse(result)

    def test_non_ssh_rule_does_not_match(self):
        security_group = {
            "GroupId": "sg-test123",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [
                        {"CidrIp": "157.50.178.203/32"}
                    ],
                }
            ],
        }

        result = check_ip_in_security_group(
            security_group,
            "157.50.178.203",
        )

        self.assertFalse(result)


class TestSSHRuleAddition(unittest.TestCase):

    def setUp(self):
        self.config_patcher = patch(
            "src.update_security_group.load_config",
            return_value=TEST_CONFIG.copy(),
        )
        self.mock_load_config = self.config_patcher.start()
        self.addCleanup(self.config_patcher.stop)

    @patch("src.update_security_group.boto3.client")
    def test_add_ssh_rule_success(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        add_ssh_rule(
            "sg-test123",
            "157.50.178.203",
        )

        mock_ec2.authorize_security_group_ingress.assert_called_once()

    @patch("src.update_security_group.boto3.client")
    def test_add_duplicate_ssh_rule(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        mock_ec2.authorize_security_group_ingress.side_effect = ClientError(
            {
                "Error": {
                    "Code": "InvalidPermission.Duplicate",
                    "Message": "Rule already exists",
                }
            },
            "AuthorizeSecurityGroupIngress",
        )

        result = add_ssh_rule(
            "sg-test123",
            "157.50.178.203",
        )

        self.assertIsNone(result)


class TestSSHAutomation(unittest.TestCase):

    def setUp(self):
        self.security_group = {
            "GroupId": "sg-test123",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [
                        {"CidrIp": "157.50.178.203/32"}
                    ],
                }
            ],
        }

    @patch("src.update_security_group.add_ssh_rule")
    def test_update_when_ip_not_authorized(self, mock_add):
        self.security_group["IpPermissions"] = []

        update_ssh_rule(
            self.security_group,
            "157.50.178.203",
        )

        mock_add.assert_called_once_with(
            "sg-test123",
            "157.50.178.203",
        )

    @patch("src.update_security_group.add_ssh_rule")
    def test_update_when_ip_already_authorized(self, mock_add):
        update_ssh_rule(
            self.security_group,
            "157.50.178.203",
        )

        mock_add.assert_not_called()


class TestStaleSSHRuleCleanup(unittest.TestCase):

    def setUp(self):
        self.security_group = {
            "GroupId": "sg-test123",
            "IpPermissions": [],
        }

    @patch("src.update_security_group.boto3.client")
    def test_no_stale_rules(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        remove_stale_ssh_rules(
            self.security_group,
            "157.50.178.203",
        )

        mock_ec2.revoke_security_group_ingress.assert_not_called()

    @patch("src.update_security_group.boto3.client")
    def test_preserve_manually_created_rule(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        self.security_group["IpPermissions"] = [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {
                        "CidrIp": "192.168.1.100/32",
                        "Description": "Manual SSH access",
                    }
                ],
            }
        ]

        remove_stale_ssh_rules(
            self.security_group,
            "157.50.178.203",
        )

        mock_ec2.revoke_security_group_ingress.assert_not_called()

    @patch("src.update_security_group.boto3.client")
    def test_remove_stale_rule_and_preserve_current_ip(
        self,
        mock_boto_client,
    ):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        self.security_group["IpPermissions"] = [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {
                        "CidrIp": "192.168.1.100/32",
                        "Description": (
                            "Managed-By: AWS-EC2-IP-Automation"
                        ),
                    },
                    {
                        "CidrIp": "157.50.178.203/32",
                        "Description": (
                            "Managed-By: AWS-EC2-IP-Automation"
                        ),
                    },
                ],
            }
        ]

        remove_stale_ssh_rules(
            self.security_group,
            "157.50.178.203",
        )

        mock_ec2.revoke_security_group_ingress.assert_called_once()

    @patch("src.update_security_group.boto3.client")
    def test_aws_permission_error_during_cleanup(self, mock_boto_client):
        mock_ec2 = MagicMock()
        mock_boto_client.return_value = mock_ec2

        self.security_group["IpPermissions"] = [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {
                        "CidrIp": "192.168.1.100/32",
                        "Description": (
                            "Managed-By: AWS-EC2-IP-Automation"
                        ),
                    }
                ],
            }
        ]

        mock_ec2.revoke_security_group_ingress.side_effect = ClientError(
            {
                "Error": {
                    "Code": "UnauthorizedOperation",
                    "Message": "Access denied",
                }
            },
            "RevokeSecurityGroupIngress",
        )

        with self.assertRaises(RuntimeError):
            remove_stale_ssh_rules(
                self.security_group,
                "157.50.178.203",
            )


if __name__ == "__main__":
    unittest.main()

