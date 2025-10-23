import json
import time
import urllib.error
import urllib.parse
import urllib.request

from fastmcp import FastMCP
import sqlite3
import asyncio

import ssl
import socket
import datetime
from pprint import pprint

SHODAN_API_KEY = "61RaP8opqvLifmxXyK36GYYVrUyaiXmL"  
VIRUSTOTAL_API_KEY = "3554cc0f4013753332d9a1210dce5800d582a63d9a8b36cd55aa2c9e9aa0be96"

mcp = FastMCP(name="Explain Alerts Server")

@mcp.tool()
# "Tell me the chain of parent processes that led to this event."
def get_process_ancestry(event_id: int) -> list[dict]:
    """
    Retrieve the full process ancestry chain for a given event. Returns both 'current' and 
    'real' ancestry types with full paths, process IDs, signed status, and ModTs
    """
    conn = sqlite3.connect("/Users/ranjanarajagopalan/alerts/process_events.db")
    c = conn.cursor()
    c.execute("""
        SELECT ancestry_type, process_full_path, process_pid, process_binary_signed, process_binary_mod_ts
        FROM process_ancestry 
        WHERE event_id = ?
    """, (event_id,))
    rows = c.fetchall()
    conn.close()
    return [
        {
            "ancestry_type": row[0],
            "path": row[1],
            "pid": row[2],
            "signed": row[3],
            "mod_ts": row[4]
        }
        for row in rows
    ]

@mcp.tool()
# "What parameters was this executable launched with?"
def get_process_cmdline(event_id: int) -> str:
    """
    Retrieve the command-line arguments used to launch the process associated with a specific event.
    """
    conn = sqlite3.connect("/Users/ranjanarajagopalan/alerts/process_events.db")
    c = conn.cursor()
    c.execute("SELECT process_cmd_line_argument FROM events WHERE id = ?", (event_id,))
    result = c.fetchone()
    conn.close()
    return result[0] if result else "No command line argument"


@mcp.tool()
# "What binary was actually executed during this event?"
def get_absolute_paths(event_id: int) -> list[str]:
    """
    Return the absolute path of the most recently spawned executable 
    (the first entry in the current process ancestry) for a given event.
    """
    conn = sqlite3.connect("/Users/ranjanarajagopalan/alerts/process_events.db")
    c = conn.cursor()
    
    # Get the most recent process in the current ancestry
    c.execute("""
        SELECT process_full_path
        FROM process_ancestry
        WHERE event_id = ? AND ancestry_type = 'current'
        ORDER BY id ASC
        LIMIT 1
    """, (event_id,))
    
    result = c.fetchone()
    conn.close()
    return result[0] if result else "Not found"

# # find all processes that were directly spawned by the given process
# # def get_children_of_process(process_pid: int) -> list[dict]:
# #     c = conn.cursor()

# #     # Find all events where this process appears in current ancestry, gathering all event IDs
# #     c.execute("""
# #         SELECT DISTINCT event_id
# #         FROM process_ancestry
# #         WHERE ancestry_type = 'current' AND process_pid = ?
# #     """, (process_pid,))
# #     event_ids = [row[0] for row in c.fetchall()]

# #     result = []

#       # For Each Event, Load the Ancestry List, gives the ancestry in order
# #     for eid in event_ids:
# #         c.execute("""
# #             SELECT process_pid, process_full_path
# #             FROM process_ancestry
# #             WHERE event_id = ? AND ancestry_type = 'current'
# #             ORDER BY id ASC
# #         """, (eid,))
# #         ancestry = c.fetchall()

# #         # ancestry = [ (pid, path), ... ]
#           # Walk the List and Match Parent-Child Pairs 
# #         for i in range(1, len(ancestry)):
# #             child_pid, child_path = ancestry[i - 1]
# #             parent_pid, parent_path = ancestry[i]

# #             if parent_pid == process_pid:
# #                 result.append({
# #                     "event_id": eid,
# #                     "parent_pid": parent_pid,
# #                     "parent_path": parent_path,
# #                     "child_pid": child_pid,
# #                     "child_path": child_path
# #                 })

# #     conn.close()
# #     return result


# fetch_url function sends a GET request and returns the status code and response content
def fetch_url_shodan(url, useragent="FastMCP", timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": useragent})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return {
            'code': str(response.getcode()),
            'content': response.read().decode('utf-8')
        }

# def fetch_url_shodan(url, useragent="FastMCP", timeout=10):
#     req = urllib.request.Request(url, headers={"User-Agent": useragent})
#     try:
#         with urllib.request.urlopen(req, timeout=timeout) as response:
#             return {
#                 'code': str(response.getcode()),
#                 'content': response.read().decode('utf-8')
#             }
#     except urllib.error.HTTPError as e:
#         print(f"HTTPError {e.code}: {e.reason}")
#         print(f"URL: {url}")
#         print(f"Response: {e.read().decode('utf-8')}")
#         raise

# @mcp.tool()
# Shodan is a search engine for Internet-connected devices. When you query an IP 
# address through Shodan’s Host API, it returns detailed information about the devices and services running on that IP.
def getShodanInfo(ip_address):
    """
    Query Shodan for detailed info about a given IP address.
    Returns information such as organization, country, operating system, open ports, and much more.
    """
    url = f"https://ipinfo.io/{ip_address}/json"
    res = fetch_url_shodan(url)
    time.sleep(1)

   # 403 = Forbidden (likely bad API key or over quota), 401 = Unauthorized (invalid API key)
    if res['code'] in ["403", "401"]:
        print("SHODAN API key seems to have been rejected or you have exceeded usage limits.")
        return None

    if not res['content']:
        print(f"No SHODAN info found for {ip_address}")
        return None

    try:
        r = json.loads(res['content'])
        if "error" in r:
            print(f"Error returned from SHODAN: {r['error']}")
            return None
        return r # get back Python dictionary with all the data Shodan knows about that IP address
    except Exception as e:
        print(f"Error processing JSON response from SHODAN: {e}")
        return None

# TESTING SHODAN
if __name__ == "__main__":
    ip = "142.250.190.46"  # Example IP to test
    info = getShodanInfo(ip)
    print(json.dumps(info, indent=2))


def fetch_url_virustotal(url, useragent="FastMCP", timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": useragent})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return {
            'code': str(response.getcode()),
            'content': response.read().decode('utf-8')
        }

@mcp.tool()
def getVirusTotalInfo(file_hash):
    """
    Query VirusTotal API for a file hash.
    Returns JSON dict with scan results if found.
    """
    params = urllib.parse.urlencode({
        'resource': file_hash,
        'apikey': VIRUSTOTAL_API_KEY,
    })
    url = f"https://www.virustotal.com/vtapi/v2/file/report?{params}"
    res = fetch_url_virustotal(url)

    if res['code'] == "204":
        print("VirusTotal request was throttled (rate limit hit).")
        return None

    if not res['content']:
        print(f"No VirusTotal info found for {file_hash}")
        return None

    try:
        r = json.loads(res['content'])
        if r.get("response_code") == 0:
            print("Hash not found in VirusTotal.")
            return None
        return r
    except Exception as e:
        print(f"Error processing JSON response from VirusTotal: {e}")
        return None

    # VirusTotal public API allows 4 requests/min → wait
    time.sleep(15)

#TESTING VIRUSTOTAL
# if __name__ == "__main__":
#     # EICAR test file (harmless): SHA256
#     hash_val = "44d88612fea8a8f36de82e1278abb02f"
#     result = getVirusTotalInfo(hash_val)
#     if result:
#         print(json.dumps(result, indent=2))

@mcp.tool()
def get_cert_info(hostname, port=443): # default to port 443 (standard for HTTPS)
    """
    Given a URL or domain name, this tool connects to the server over HTTPS and retrieves its SSL/TLS certificate. It extracts 
    key certificate details including the issuing authority, validity period, and the domains it's valid for.


    """
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port)) as sock: # open a raw TCP socket connection to the host and port
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock: # upgrade the TCP connection to TLS using the context ctx
            cert = ssock.getpeercert()
            return {
                    "issuer": cert.get("issuer"),
                    "subject": cert.get("subject"),
                    "notBefore": cert.get("notBefore"),
                    "notAfter": cert.get("notAfter"),
                    "subjectAltName": cert.get("subjectAltName", []),
                }

trusted_cert_hashes = {
    "55926084EC963A64B96E2ABE01CE0BA86A64FBFEBCC7AAB5AFC155B37FD76066",
    "18CE6CFE7BF14E60B2E347B8DFE868CB31D02EBB3ADA271569F50343B46DB3A4",
    "1BA5B2AA8C65401A82960118F80BEC4F62304D83CEC4713A19C39C011EA46DB4",
    "8ECDE6884F3D87B1125BA31AC3FCB13D7016DE7F57CC904FE1CB97C6AE98196E",
    "E35D28419ED02025CFA69038CD623962458DA5C695FBDEA3C22B0BFB25897092",
    "5C58468D55F58E497E743982D2B50010B6D165374ACF83A7D4A32DB768C4408E",
    "B676F2EDDAE8775CD36CB0F63CD1D4603961F49E6265BA013A2F0307B6D0B804",
    "F356BEA244B7A91EB35D53CA9AD7864ACE018E2D35D5F8F96DDF68A6F41AA474",
    "57DE0583EFD2B26E0361DA99DA9DF4648DEF7EE8441C3B728AFA9BCDE0F9B26A",
    "9A114025197C5BB95D94E63D55CD43790847B646B23CDF11ADA4A00EFF15FB48",
    "EDF7EBBCA27A2A384D387B7D4010C666E2EDB4843E4C29B4AE1D5B9332E6B24D",
    "657CFE2FA73FAA38462571F332A2363A46FCE7020951710702CDFBB6EEDA3305",
    "EAA962C4FA4A6BAFEBE415196D351CCD888D4F53F3FA8AE6D7C466A94E6042BB",
    "5CC3D78E4E1D5E45547A04E6873E64F90CF9536D1CCC2EF800F355C4C5FD70FD",
    "C0A6F4DC63A24BFDCF54EF2A6A082A0A72DE35803E2FF5FF527AE5D87206DFD5",
    "49E7A442ACF0EA6287050054B52564B650E4F49E42E348D6AA38E039E957B1C1",
    "EEC5496B988CE98625B934092EEC2908BED0B0F316C2D4730C84EAF1F3D34881",
    "91E2F5788D5810EBA7BA58737DE1548A8ECACD014598BC0B143E041B17052552",
    "FD73DAD31C644FF1B43BEF0CCDDA96710B9CD9875ECA7E31707AF3E96D522BBD",
    "D48D3D23EEDB50A459E55197601C27774B9D7B18C94D5A059511A10250B93168",
    "E3B6A2DB2ED7CE48842F7AC53241C7B71D54144BFB40C11F3F1D0B42F5EEA12D",
    "31AD6648F8104138C738F39EA4320133393E3A18CC02296EF97C2AC9EF6731D0",
    "3E9099B5015E8F486C00BCEA9D111EE721FABA355A89BCF1DF69561E3DC6325C",
    "4348A0E9444C78CB265E058D5E8944B4D84F9662BD26DB257F8934A443C70161",
    "552F7BDCF1A7AF9E6CE672017F4F12ABF77240C78E761AC203D1D9D20AC89988",
    "7431E5F4C3C1CE4690774F0B61E05440883BA9A01ED00BA6ABD7806ED3B118CF",
    "7D05EBB682339F8C9451EE094EEBFEFA7953A114EDB2F44949452FAB7D2FC185",
    "7E37CB8B4C47090CAB36551BA6F45DB840680FBA166A952DB100717F43053FC2",
    "CB3CCBB76031E5E0138F8DD39A23F9DE47FFC35E43C1144CEA27D46A5AB1CB5F",
    "E23D4A036D7B70E9F595B1422079D2B91EDFBB1FB651A0633EAA8A9DC5F80703",
    "40F6AF0346A99AA1CD1D555A4E9CCE62C7F9634603EE406615833DC8C8D00367",
    "86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B"
}

@mcp.tool()
def is_cert_trusted(sha256_hash: str) -> dict:
    """
    Checks if a certificate (identified by SHA-256 hash) is in the trusted root store.
    """
    normalized = sha256_hash.strip().upper()
    return {
        "sha256": normalized,
        "trusted": normalized in trusted_cert_hashes
    }

if __name__ == "__main__":
    mcp.run()

