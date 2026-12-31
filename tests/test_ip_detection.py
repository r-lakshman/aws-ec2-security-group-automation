import unittest
from unittest.mock import patch, MagicMock

from src.update_security_group import get_public_ip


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


if __name__ == "__main__":
    unittest.main()
