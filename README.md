# Decentralized Personal Identity Management System (DPIS) 
DPIS is a high-performance, hybrid Web3 application designed to secure sensitive identity documents. It utilizes hardware-accelerated AES-GCM encryption on a Python backend to prepare files for decentralized storage on the IPFS network, completely eliminating browser-based memory crashes.

## Key Features 
* **Hardware Acceleration**: Utilizes native CPU AES-NI instructions. 
* **True Streaming**: Encrypts files in 1MB chunks; memory safe for multi-gigabyte files.
* * **Decentralized Storage**: Integrates with the Pinata API for IPFS pinning.
* * **Authenticated Encryption**: AES-GCM ensures both confidentiality and data integrity.

## Installation Instructions 
1. Clone the repository: `git clone https://github.com/Harish2145/DPIS`
2. 2. Navigate to the directory: `cd DPIS`
3. 3. Create a virtual environment: `python -m venv venv`
4. Activate the environment: `venv\Scripts\activate`
5. Install dependencies: `pip install -r requirements.txt`

## Dependencies (requirements.txt) 
* `Flask==3.0.0` * `Flask-Cors==4.0.0`
* `pycryptodome==3.19.0`
* `requests==2.31.0`

## Usage 
1. Run the Flask backend: `python server.py`
2. Open `index.html` in a modern web browser.
3. You will need a free Pinata Cloud API JWT token to upload files.
