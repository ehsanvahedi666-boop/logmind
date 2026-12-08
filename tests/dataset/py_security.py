import subprocess
import pickle


def run(cmd, blob):
    subprocess.call(cmd, shell=True)
    return pickle.loads(blob)
