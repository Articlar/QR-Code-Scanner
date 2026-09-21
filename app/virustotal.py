import os
import requests
import base64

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

def submit_file_for_analysis(file_path):
    result = upload_file(file_path)

    return result["data"]["id"]

def get_analysis_status(analysis_id):
    url = f"{BASE_URL}/analyses/{analysis_id}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(url, headers=headers, timeout=10)
    response.raise_for_status()

    data = response.json()["data"]
    attributes = data.get("attributes", {})

    return {
        "status": attributes.get("status"),
        "stats": attributes.get("stats", {})
    }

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

def lookup_url(url):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    endpoint = f"{BASE_URL}/urls/{url_id}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(endpoint, 
                            headers=headers, 
                            timeout=10
    )

    if response.status_code == 404:
        return "Not found in VT"

    response.raise_for_status()

    data = response.json()
    attributes = data["data"]["attributes"]

    return {
        "url": attributes.get("url"),
        "reputation": attributes.get("reputation"),
        "last_analysis_stats": attributes.get(
            "last_analysis_stats",
            {}
        )
    }