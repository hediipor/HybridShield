# HybridShield
Hybrid IDS configuration and analysis suite using Suricata and Jupyter notebooks

## What it does
This repository bundles a Suricata IDS configuration (`hybridshield.yaml`) together with a set of local detection rules (`local.rules`). A shell script (`test.sh`) allows you to run Suricata against a collection of PCAP files that illustrate common attacks such as port scans, brute‑force SSH attempts, and SYN floods. In addition, a series of Jupyter notebooks walk through the workflow of exploring the CICIDS2017 dataset, preprocessing the data, generating a synthetic dataset, and training machine‑learning models for traffic classification.

## Tech stack
- **Suricata** – open‑source intrusion detection system (IDS)
- **YAML** – configuration format for Suricata (`hybridshield.yaml`)
- **Jupyter Notebook** – Python notebooks for data exploration, preprocessing, synthetic data generation, and ML modeling
- **Shell** – test script (`test.sh`) to execute Suricata on sample PCAPs

## Getting started
<!-- No installation scripts are provided; install Suricata and the required Python packages manually -->
1. Install Suricata on your system (e.g., `apt-get install suricata` on Debian/Ubuntu).
2. Clone the repository and navigate to the `idps/suricata` directory.
3. Run the test script to verify the IDS configuration against the sample PCAPs:
   ```sh
   cd idps/suricata
   ./test.sh
   ```
4. Open any notebook in the `notebooks/` folder with Jupyter to explore the data and models:
   ```sh
   jupyter notebook notebooks/01_exploration_cicids2017.ipynb
   ```

## Usage
- **Suricata testing**: `./test.sh` will start Suricata with the provided `hybridshield.yaml` and `local.rules`, processing each PCAP in `../pcaps/` and outputting alerts.
- **Data analysis**: Launch the notebooks sequentially to reproduce the analysis pipeline—from raw traffic exploration to ML model training.

<!-- TODO: add a screenshot -->

## License
No license file is present in the repository.
