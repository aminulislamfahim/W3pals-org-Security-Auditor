# SYNTHETIC FIXTURE - intentionally insecure, never deploy.
import subprocess, hashlib, pickle, yaml

def run(cmd):
    return subprocess.call(cmd, shell=True)          # B602

def weak_hash(p):
    return hashlib.md5(p.encode()).hexdigest()        # B324

def load(blob):
    return pickle.loads(blob)                         # B301

def cfg(s):
    return yaml.load(s)                               # B506

PASSWORD = "hunter2-synthetic"                        # B105
