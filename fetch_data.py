import requests
import os
import time
import zipfile
import io

def download_malware_bazaar_samples(save_dir, limit=20):
    if not os.path.exists(save_dir):
        os.makedirs(save_dir)

    print(f"[*] Fetching {limit} recent malware samples from MalwareBazaar...")
    
    url = "https://mb-api.abuse.ch/api/v1/"
    
    # ADD THIS: A proper User-Agent to prevent 401 Unauthorized errors
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Argus-Research-Bot'
    }
    
    data = {
        "query": "get_list",
        "selector": "time"
    }

    try:
        # Pass headers here
        response = requests.post(url, data=data, headers=headers)
        response.raise_for_status()
        json_data = response.json()
        
        samples = json_data.get('data', [])[:limit]
        
        for i, sample in enumerate(samples):
            sha256 = sample['sha256_hash']
            family = sample.get('signature', 'unknown').replace('/', '_')
            
            final_exe_path = os.path.join(save_dir, f"{family}_{sha256}.exe")
            if os.path.exists(final_exe_path):
                print(f"[-] [{i+1}/{limit}] Already exists: {family}")
                continue

            print(f"[+] [{i+1}/{limit}] Downloading {family} ({sha256[:10]}...)")
            
            dl_data = {"query": "get_file", "sha256_hash": sha256}
            # Pass headers here too
            dl_response = requests.post(url, data=dl_data, headers=headers)
            
            if dl_response.status_code == 200:
                try:
                    z = zipfile.ZipFile(io.BytesIO(dl_response.content))
                    z.extractall(save_dir, pwd=b"infected")
                    
                    extracted_path = os.path.join(save_dir, sha256)
                    if os.path.exists(extracted_path):
                        os.rename(extracted_path, final_exe_path)
                        print(f"    -> Saved successfully.")
                        
                except Exception as e:
                    print(f"    -> Error unzipping: {e}")
            
            time.sleep(1)
            
    except Exception as e:
        print(f"[!] API Error: {e}")

if __name__ == "__main__":
    MALWARE_DIR = "./data/malware"
    download_malware_bazaar_samples(MALWARE_DIR, limit=10)alware s = json_data.get('data', [])[:limit]
        
        for i, sample in enumerate(samples):
            sha256 = sample['ha256_hash']
            family = sample.get('signature', 'unknown').replace('/', '_') # Clean family name
            
           # Skip if already dwnloaded
            final_exe_path = os.path.join(save_dir, f"{family}_{sha256}.exe")
            if os.path.exists(final_exe_path):
                print(f"[-] [{i+1}/{limit}] Already exists: {family}_{sha256}")
                continue

            print(f"[+] [{i+1}/
