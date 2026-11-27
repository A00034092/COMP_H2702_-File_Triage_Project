File Triage and Hash Analysis

COMP H2702 Scripting for Cybersecurity, individual project, Scenario C.

The tool checks every file in a folder. For each file it shows the name, extension, size, last modified time and SHA-256 hash, and compares the hash with a reference list to mark the file as KNOWN or UNKNOWN. It also finds files that have the same content under different names and gives each file a LOW, MEDIUM or HIGH review priority. The results are printed and saved to reports/triage_report.txt and reports/triage_report.json. Files are only read. Nothing is run or uploaded.

Extra checks are done by plugins in the plugins folder: one compares the file content with its extension, the other runs the YARA rules from rules/triage_rules.yar. Any .py file in plugins with a run() function is loaded automatically, so optional_plugins/md5_plugin.py can be copied there to add MD5 hashes.

Setup

You need Python 3.8 or newer. Install the dependency from the project folder:

python -m pip install -r requirements.txt

This installs yara-python, which the YARA plugin uses. Without it the tool still works and only skips the YARA check.

Input files

data contains the five supplied sample files and hashes_reference.csv with known hashes (columns sha256,label).

rules/triage_rules.yar contains the YARA rules.

test_data contains a few extra safe files I made for testing, and test_data/references/bad_reference.csv has some broken rows.

How to run

Run the commands from the project folder.

python triage.py

python triage.py test_data

python triage.py test_data test_data/references/bad_reference.csv

With no arguments the tool checks data against data/hashes_reference.csv. The first argument is the folder to check and the second is the reference CSV.

After running triage.py you can check the hashes a second way in PowerShell. This script calculates them again with Get-FileHash and compares them with the Python report:

powershell -ExecutionPolicy Bypass -File verify_hashes.ps1
