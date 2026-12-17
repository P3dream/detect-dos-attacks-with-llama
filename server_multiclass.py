#!/usr/bin/env python3
from fastapi import FastAPI, Request, HTTPException
from pydantic import BaseModel
from uuid import uuid4
from datetime import datetime
from ollama import chat
from contextlib import asynccontextmanager
import json
import psutil
import os
import re
import pynvml
from resource_monitor import ResourceMonitor

# ----------------- Config -----------------
REQUESTS_LOG_PATH = "multiclass.requests.log"
results_by_id = {}
_gpu_handle = None

# ----------------- Lifespan -----------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    global _gpu_handle

    try:
        pynvml.nvmlInit()
        _gpu_handle = pynvml.nvmlDeviceGetHandleByIndex(0)
        gpu_name = pynvml.nvmlDeviceGetName(_gpu_handle)
        print(f"✅ GPU encontrada: {gpu_name}")
    except Exception as e:
        print(f"⚠️ GPU não disponível: {e}")

    yield

    try:
        pynvml.nvmlShutdown()
    except Exception:
        pass

# ----------------- Instância da API -----------------
app = FastAPI(title="Multiclass DoS Detection API", lifespan=lifespan)

# ----------------- Schemas -----------------
VALID_LABELS = {"BENIGN", "UDPLag", "UDP", "Syn"}

class MulticlassAnalysis(BaseModel):
    classification: str
    justification: str

# ----------------- Helpers -----------------
def append_requests_log(obj):
    try:
        with open(REQUESTS_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False, indent=2) + ",\n")
    except Exception as e:
        print("❌ Falha ao gravar log:", e)

def measure_resources(start_time, monitor):
    mem_info = psutil.Process(os.getpid()).memory_info()
    elapsed  = (datetime.now() - start_time).total_seconds()
    usage    = monitor.summary()

    return {
        "timings": {"total": f"{elapsed:.3f} s"},
        "memory": {
            "server_rss_MB": round(mem_info.rss / 1024 / 1024, 2),
            "ollama_rss_MB": usage["ollama_rss_MB"],
        },
        "cpu_percent": usage["cpu_percent"],
        "gpu": usage["gpu"],
        "collector_version": usage["collector_version"],
        "ollama_processes": usage["ollama_processes"],
        "samples": usage["samples"],
    }

# ----------------- Endpoint principal -----------------
@app.post("/ia")
async def analyze_packets(request: Request):
    start_time = datetime.now()
    data = await request.json()
    print("📥 Recebido:", data)

    exec_id = str(uuid4())
    try:
        prompt = f"""
            Analyze the following network flow and classify it strictly as one of: BENIGN, UDPLag, UDP, or Syn.

            Return STRICTLY a single JSON object matching the schema:

            {{
                "classification": "BENIGN" or "UDPLag" or "UDP" or "Syn",
                "justification": "It was classified like this because of... "
            }}

            <flow>
            {data}
            </flow>
            """
        token_count = len(prompt.split())
        print(f"📥 Prompt length: {len(prompt)} chars")
        print(f"🔢 Token count (approx): {token_count}")

        with ResourceMonitor(_gpu_handle) as monitor:
            response = chat(
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a network security analyst specialized in detecting DDoS attacks. "
                            "Analyze the network flow features and respond only with a valid JSON object "
                            "containing the field 'classification', which must be one of the following: "
                            "'BENIGN', 'UDPLag', 'UDP', or 'Syn'. Also include a 'justification' field."
                        )
                    },
                    {"role": "user", "content": prompt}
                ],
                model="genguardian-multiclass:latest",
                format=MulticlassAnalysis.model_json_schema(),
                stream=False
            )

        content = (response.message.content or "").strip()
        print("🧠 Raw Ollama response:", content)

        try:
            result = MulticlassAnalysis.model_validate_json(content)
        except Exception:
            match = re.search(r"\{[\s\S]*\}", content)
            if not match:
                raise ValueError("Não foi possível encontrar JSON válido na resposta do modelo.")
            result = MulticlassAnalysis.model_validate_json(match.group(0))

        # Valida se a classe retornada é válida
        if result.classification not in VALID_LABELS:
            raise ValueError(f"Label inválido retornado pelo modelo: '{result.classification}'")

        results_by_id[exec_id] = result
        print("✅ Parsed result:", result)

        metrics  = measure_resources(start_time, monitor)
        log_data = {
            "id": exec_id,
            "datetime": start_time.isoformat(),
            "requestTokens": token_count,
            "requestChars": len(prompt),
            "request": data,
            "response": result.dict(),
            **metrics
        }
        append_requests_log(log_data)

        return {"exec_id": exec_id, "result": result}

    except Exception as e:
        append_requests_log({
            "id": exec_id,
            "datetime": datetime.now().isoformat(),
            "error": str(e),
            "request": data
        })
        print("❌ Erro ao processar a requisição:", e)
        raise HTTPException(status_code=500, detail="Erro interno ao processar a solicitação.")

# ----------------- Endpoint auxiliar -----------------
@app.get("/analise/{exec_id}")
async def get_result(exec_id: str):
    result = results_by_id.get(exec_id)
    if not result:
        raise HTTPException(status_code=404, detail="Result not found")
    return result

# ----------------- Test endpoint -----------------
@app.get("/test")
async def test():
    return {"status": "API is running. Use POST /ia with flow data to analyze."}

# ----------------- Inicialização -----------------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server_multiclass:app", host="0.0.0.0", port=3000, reload=True)