import os
import requests
import base64
import time

from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

BASE_URL = "https://www.virustotal.com/api/v3"

def lookup_hash(file_hash):
    url = f"{BASE_URL}/files/{file_hash}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        url,
        headers=headers,
        timeout=10
    )

    if response.status_code == 404:
        return "Not found in VT"

    response.raise_for_status()
    data = response.json()
    attributes = data["data"]["attributes"]

    return {
        "sha256": attributes.get("sha256"),
        "md5": attributes.get("md5"),
        "sha1": attributes.get("sha1"),
        "file_type": attributes.get("type_description"),
        "file_names": attributes.get("names", []),
        "reputation": attributes.get("reputation"),
        "last_analysis_stats": attributes.get("last_analysis_stats", {})
    }

def upload_file(file_path):
    url = f"{BASE_URL}/files"

    headers = {
        "x-apikey": API_KEY
    }

    with open(file_path, "rb") as file:
        files = {
            "file": file
        }

        response = requests.post(
            url,
            headers=headers,
            files=files,
            timeout=60
        )

    response.raise_for_status()

    return response.json()

def get_file_behaviours(file_hash):
    url = f"{BASE_URL}/files/{file_hash}/behaviours"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(url, headers=headers, timeout=10)

    if response.status_code == 404:
        return []

    response.raise_for_status()

    reports = response.json().get("data", [])

    return [
        {
            "sandbox_name": report.get("attributes", {}).get("sandbox_name"),
            "verdicts": report.get("attributes", {}).get("verdicts", []),
            "tags": report.get("attributes", {}).get("tags", [])
        }
        for report in reports
    ]

def _get_url_report(url_id):
    endpoint = f"{BASE_URL}/urls/{url_id}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        endpoint,
        headers=headers,
        timeout=10
    )

    if response.status_code == 404:
        return None

    response.raise_for_status()
    attributes = response.json()["data"]["attributes"]

    return {
        "url": attributes.get("url"),
        "reputation": attributes.get("reputation"),
        "last_analysis_stats": attributes.get("last_analysis_stats", {})
    }


def _get_analysis(analysis_id):
    url = f"{BASE_URL}/analyses/{analysis_id}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        url,
        headers=headers,
        timeout=10
    )
    response.raise_for_status()
    return response.json()

def submit_file_for_analysis(file_path):
    result = upload_file(file_path)
    return result["data"]["id"]

def submit_url_for_analysis(url):
    endpoint = f"{BASE_URL}/urls"

    headers = {
        "x-apikey": API_KEY
    }

    # VT v3 expects form-encoded data (not JSON) for POST /urls
    response = requests.post(
        endpoint,
        headers=headers,
        data={"url": url},
        timeout=10
    )
    response.raise_for_status()
    return response.json()["data"]["id"]


def get_analysis_status(analysis_id):
    attributes = _get_analysis(analysis_id)["data"].get("attributes", {})
    return {
        "status": attributes.get("status"),
        "stats": attributes.get("stats", {})
    }


def lookup_url(url, auto_submit=True, max_wait=15, poll_interval=5):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    report = _get_url_report(url_id)
    if report is not None:
        return report

    if not auto_submit:
        return "Not found in VT"

    try:
        analysis_id = submit_url_for_analysis(url)
        deadline = time.monotonic() + max_wait

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            # Sleep first: fresh submissions almost always start as "queued", saving a request
            time.sleep(min(poll_interval, remaining))

            payload = _get_analysis(analysis_id)
            attributes = payload.get("data", {}).get("attributes", {})

            if attributes.get("status") == "completed":
                # Prefer VT's canonical url_info ID (handles trailing slashes / casing)
                resolved_id = (
                    payload.get("meta", {}).get("url_info", {}).get("id") or url_id
                )
                final_report = _get_url_report(resolved_id)
                if final_report is not None:
                    return final_report

                return {
                    "url": url,
                    "reputation": None,
                    "last_analysis_stats": attributes.get("stats", {})
                }
    except requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code in (400, 429):
            return "Not found in VT"
        raise

    return "Not found in VT"