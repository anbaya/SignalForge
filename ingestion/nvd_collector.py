import httpx
import json
from typing import Any
from pathlib import Path
from datetime import datetime


# general variables

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"

url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

vlimit = 20

required_keys = {"resultsPerPage", "startIndex", "totalResults", "vulnerabilities"}

# helpers

def is_structuer_ok(payload: dict) -> bool:
    for k in required_keys:
        if k not in payload:
            return False
    return True

def is_vul_list_ok(vlist) -> bool:
    if not isinstance(vlist, list):
        return False
    for c in vlist:
        if not isinstance(c["cve"], dict):
            print ("vulnerabilities list is invalid: all cve objects should be type of dict!")
            return False
        elif "cve" not in c:
            print ("vulnerabilities list is invalid: list should contain cve objects only!")
            return False
        elif "id" not in c["cve"]:
            print ("vulnerabilities list is invalid: all cve objects should have id")
            return False
    return True

# fetch

def fetch_nvd(url, vlimit) -> dict:
    try:
        response = httpx.get(url, params={"resultsPerPage": vlimit}, timeout=15.0)
        response.raise_for_status()
        content_type = response.headers.get("content-type", "")
        if "application/json" not in content_type.lower():
            raise ValueError(f"Expected JSON respone, got Content-Type: {content_type!r}")
        return response.json()
    except httpx.TimeoutException:
        print ("Error: request time out")
        return
    except httpx.tatusError as e:
        if e.response.status_code == 429:
            print("Error: Rate limit reached")
        else:
            print (f"Error code: {e.response.status_code}")
        return
    except httpx.ConnectError:
        print ("Error: network/transport failures")
        return
    except httpx.requestError:
        print ("Error: error during response")
        return
    except json.JSONDecodeError:
        print ("Error: invalid response json body")
        return

# validate

def validate_res(res) -> bool:
    if not isinstance(res, dict) or not is_structuer_ok(res):
        print ("json body is not a dict or invalid")
        return False
    if not is_vul_list_ok(res["vulnerabilities"]):
        return False
    return True
    
# save

def save_nvd_json(res: dict):
    with open(f"{RAW_DATA_DIR}/res.json", "w", encoding="utf-8") as f:
        json.dump(res, f, indent=4)
# main for loging and caling steps

res = fetch_nvd(url, vlimit)
if res and validate_res(res):
    save_nvd_json(res)
