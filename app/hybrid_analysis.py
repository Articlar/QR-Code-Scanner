import os

import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY")

BASE_URL = "https://www.hybrid-analysis.com/api/v2"

DEFAULT_ENVIRONMENT_ID = 160

def _headers():
    return {
        "api-key": API_KEY,
        "user-agent": "Falcon Sandbox"
    }


def submit_file(file_path):
    if not API_KEY:
        return None

    url = f"{BASE_URL}/submit/file"

    with open(file_path, "rb") as sample_file:
        files = {"file": sample_file}
        data = {"environment_id": DEFAULT_ENVIRONMENT_ID}

        response = requests.post(
            url,
            headers=_headers(),
            files=files,
            data=data,
            timeout=60
        )

    response.raise_for_status()

    return response.json().get("job_id")


def get_report(job_id):
    if not API_KEY:
        return None

    url = f"{BASE_URL}/report/{job_id}/summary"

    response = requests.get(url, headers=_headers(), timeout=10)

    if response.status_code == 404:
        return {"status": "in_progress"}

    response.raise_for_status()

    data = response.json()

    return {
        "status": data.get("state"),
        "verdict": data.get("verdict"),
        "threat_score": data.get("threat_score"),
        "tags": data.get("tags", [])
    }
