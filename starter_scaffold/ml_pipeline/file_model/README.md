# File model

403 scores the file of each unsigned program when it starts. The score says how
much the file looks like known harmful programs. At or above the threshold, 403
raises the `harmful_file_model` alert. The model never stops a program.

- It runs on the PC, inside the service. Nothing is uploaded.
- It is a LightGBM model with 500 trees, packed into 1.8 MB.
- `crates/inference/src/file_model` reads the file and scores it, in safe Rust.

## Results

Trained on 927,038 programs first seen between September 2023 and August 2024.
Tested on 122,476 unsigned programs first seen in the 12 weeks after the training
data ends (half of a random part of the EMBER2024 test set, libraries left out):

| Alert threshold | Harmful programs caught | Safe programs flagged |
|---|---|---|
| 0.98 | 92.8% | 1.14% |
| 0.99 | 90.3% | 0.57% |
| **0.995 (shipped)** | **87.5%** | **0.30%** |

- **Harmful programs that about 70 antivirus products missed at first:** 28.6% of
  3,837 are caught. Expect new and well hidden malware to get past the model.
- **Against the published EMBER2024 model:** about the same. On the same unsigned
  programs, with 0.1% of the safe ones flagged, this model catches 85.0% and the
  published one 84.7%.
- **By type:** .NET programs are flagged by mistake most often (1.6%).
- **"Safe" is a label, not a proof.** It means that no antivirus product on
  VirusTotal flagged the file. Some of those files may be harmful.
- **What it can't see:** harmful scripts and commands, harmful libraries, signed
  malware, and programs over 64 MB. The rules in 403 cover some of these.

**On a real Windows PC image:** `testing/Test-403FileModel.ps1` scored all 5,070
different programs on GitHub's Windows Server 2025 image. It raised 1 false alarm on
the 1,169 without a trusted signature (0.09%), a small launcher for Julia made by the
Chocolatey installer. CI repeats this on a smaller set of folders.

## Train it again

```bash
pip install lightgbm numpy scikit-learn orjson git+https://github.com/FutureComputing4AI/EMBER2024
# Download the Win32, Win64 and Dot_Net archives from
# https://huggingface.co/datasets/joyce8/EMBER2024 (19 GB). They hold features, not programs.
python prepare.py Win64_train.zip 0.5 data/win64
python prepare.py Dot_Net_train.zip 0.5 data/net
python prepare.py Win32_train.zip 0.25 data/win32
python train.py model.txt data/win64 data/net data/win32
python pack.py model.txt 0.995 ../../crates/inference/src/file_model/file_model.bin
```

Preparing the data needs about 25 GB of disk, and training about 12 GB of memory.

## Sources

- [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024), Apache License 2.0:
  the training data, and the feature definitions that `prepare.py` and
  `crates/inference/src/file_model` follow. R. J. Joyce et al., "EMBER2024 - A
  Benchmark Dataset for Holistic Evaluation of Malware Classifiers", KDD 2025.
- [pefile](https://github.com/erocarrera/pefile), MIT License, Ero Carrera: how
  damaged files are read, and the tables in `tables.rs`.
- `crates/inference/testdata/setuptools-cli-32.bin` comes from
  [setuptools](https://github.com/pypa/setuptools), MIT License.
