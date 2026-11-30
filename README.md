# QuantSec Zero-IP Firmware, AI & 2030 PQC Release Gate

100% zero-binary-custody CI/CD release gate for regulated **MedTech (FDA Section 524B)**, **Autonomous Robotics (EU CRA / Machinery Reg 2023/1230)**, **Avionics (DO-326A)**, and **Enterprise AI (.safetensors / .onnx)**.

Source code, ELF/HEX firmware, and AI model weights **never leave your GitHub runner**. Only cryptographic SHA-256 digests and structural metadata are evaluated.

## Quick Start (Free Local Mode - Zero Signup)

    - name: QuantSec Zero-IP Build Gate
      uses: quantsec-advisory/zero-ip-release-gate@v1
      with:
        target_path: "./build"

## Enterprise Mode: Dual-HSM FIPS 204 PQC Seal + 4h CISA KEV Auto-VEX

Add QSA_API_KEY to GitHub Actions Secrets to Dual-HSM sign release manifests (sign.quantseccloud.com) and sync buyer/regulator Evidence Passports (vault.quantseccloud.com):

    - name: QuantSec Dual-HSM Release Gate
      uses: quantsec-advisory/zero-ip-release-gate@v1
      with:
        target_path: "./build"
        product_sku: "infusion-pump-fw-v4"
        api_key: ${{ secrets.QSA_API_KEY }}

- **Activate Release Gate & Evidence Vault:** https://www.quantsecadvisory.com/monitoring/
- **Turnkey Cleanroom Binary Testing:** deals@quantsecadvisory.com