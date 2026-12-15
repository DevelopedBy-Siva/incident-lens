import re
import requests
from typing import Tuple


def validate_url(url: str) -> Tuple[bool, str]:
    """
    Validate an HTTP(S) endpoint URL format.
    """
    if not url:
        return False, "URL is required"

    url_pattern = re.compile(
        r"^https?://"
        r"(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|"
        r"localhost|"
        r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
        r"(?::\d+)?"
        r"(?:/?|[/?]\S+)?$",
        re.IGNORECASE,
    )

    if not url_pattern.match(url):
        return False, "Invalid URL format. Must start with http:// or https://"

    return True, ""


def validate_discord_webhook(webhook_url: str) -> Tuple[bool, str]:
    """
    Validate Discord webhook URL format and test it.
    Returns (is_valid, error_message)
    """
    if not webhook_url:
        return False, "Discord webhook URL is required"

    discord_pattern = re.compile(
        r"^https://(?:www\.)?(?:discord(?:app)?\.com)/api/webhooks/\d+/[\w-]+$"
    )
    if not discord_pattern.match(webhook_url):
        return (
            False,
            "Invalid Discord webhook URL format. Expected: https://discord.com/api/webhooks/...",
        )

    try:
        response = requests.post(
            webhook_url,
            json={
                "content": "**Log Analyzer Setup**: Discord webhook verified successfully!",
                "username": "Log Analyzer",
            },
            timeout=5,
        )

        if response.status_code == 204:
            return True, "Discord webhook verified and test message sent"
        else:
            return False, f"Webhook test failed with status {response.status_code}"

    except requests.exceptions.RequestException as e:
        return False, f"Could not reach Discord webhook: {str(e)}"


def validate_email(email: str) -> Tuple[bool, str]:
    """
    Validate email format.
    Returns (is_valid, error_message)
    """
    if not email:
        return False, "Email is required"

    email_pattern = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

    if not email_pattern.match(email):
        return False, "Invalid email format"

    return True, ""
