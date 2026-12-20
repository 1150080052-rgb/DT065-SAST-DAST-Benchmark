---
dataset_info:
  features:
  - name: instruction
    dtype: string
  - name: input
    dtype: string
  - name: output
    dtype: string
  - name: cwe_ids
    list: string
  - name: cve_id
    dtype: string
  - name: severity
    dtype: string
  - name: cvss_score
    dtype: float64
  - name: repo_name
    dtype: string
  - name: func_name
    dtype: string
  - name: file_path
    dtype: string
  - name: commit_hash
    dtype: string
  - name: is_vulnerable
    dtype: int64
  splits:
  - name: train
    num_bytes: 39669197
    num_examples: 31461
  - name: validation
    num_bytes: 5289478
    num_examples: 4195
  - name: test
    num_bytes: 7934848
    num_examples: 6293
  download_size: 16329003
  dataset_size: 52893523
configs:
- config_name: default
  data_files:
  - split: train
    path: data/train-*
  - split: validation
    path: data/validation-*
  - split: test
    path: data/test-*
---
