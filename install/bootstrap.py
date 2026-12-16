import json
import subprocess
from pathlib import Path
from huggingface_hub import hf_hub_download
from utils_hash import sha256_file

print("[BOOTSTRAP] iniciado")

SCRIPT_DIR = Path(__file__).resolve().parent
BASE_DIR = SCRIPT_DIR.parent

MANIFEST_PATH = SCRIPT_DIR / "model_manifest.json"
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)

if not MANIFEST_PATH.exists():
    raise Exception(f"[ERROR] manifest não encontrado: {MANIFEST_PATH}")

with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
    manifest = json.load(f)

models = manifest.get("models", [])

if not models:
    raise Exception("[ERROR] nenhum modelo definido no manifest")

def ollama_has_model(name: str) -> bool:
    result = subprocess.run(
        ["ollama", "list"],
        capture_output=True,
        text=True
    )
    return name in result.stdout

for m in models:
    print("\n==============================")
    print(f"[MODEL] {m['name']} ({m['version']})")
    print("==============================")

    model_dir = MODEL_DIR / m["name"] / m["version"]
    model_dir.mkdir(parents=True, exist_ok=True)

    gguf_path = model_dir / m["gguf"]
    modelfile_path = model_dir / m["modelfile"]

    print("[INFO] baixando/verificando arquivos...")

    if not gguf_path.exists():
        print("[INFO] baixando GGUF...")
        hf_hub_download(
            repo_id=m["repo"],
            filename=m["gguf"],
            local_dir=str(model_dir),
            local_dir_use_symlinks=False
        )

    if not modelfile_path.exists():
        print("[INFO] baixando Modelfile...")
        hf_hub_download(
            repo_id=m["repo"],
            filename=m["modelfile"],
            local_dir=str(model_dir),
            local_dir_use_symlinks=False
        )

    print("[INFO] validando hash...")

    expected = m.get("sha256")
    if expected and expected != "PUT_HASH_HERE":
        if sha256_file(gguf_path) != expected:
            raise Exception(f"[ERROR] modelo corrompido: {m['name']}")

    print("[OK] modelo validado")

    MODEL_NAME = f"{m['name']}:{m['version']}"

    print("[INFO] verificando modelo no ollama...")

    if not ollama_has_model(MODEL_NAME):
        print("[INFO] criando modelo no ollama...")

        proc = subprocess.run(
            ["ollama", "create", MODEL_NAME, "-f", str(modelfile_path.resolve())]
        )

        if proc.returncode != 0:
            raise Exception(f"[ERROR] falha ao criar modelo: {MODEL_NAME}")

        print("[OK] modelo criado")
    else:
        print("[OK] modelo já existe")

print("\n[BOOTSTRAP] finalizado")