"""Coleta de CPU, RAM, GPU e VRAM enquanto uma inferência está em andamento."""

import threading
import time

import psutil

try:
    import pynvml
except ImportError:  # sem GPU NVIDIA
    pynvml = None

# Versão da forma de medir, gravada em cada registro do log. Registros sem esse
# campo são da coleta antiga (um só processo, GPU lida depois da inferência).
COLLECTOR_VERSION = 2

# "ollama" é o servidor; o modelo roda em um processo filho ("ollama runner" ou "llama-server").
OLLAMA_NAMES = {"ollama", "ollama.exe", "llama-server", "llama-server.exe", "ollama_llama_server.exe"}

# Janelas menores que isso dão percentuais de CPU sem sentido no Windows.
MIN_WINDOW = 0.05


class ResourceMonitor:
    """Amostra os processos do Ollama e a GPU entre a entrada e a saída do bloco `with`."""

    def __init__(self, gpu_handle=None, interval=0.2):
        self._gpu = gpu_handle
        self._interval = interval
        self._procs = {}
        self._cpu, self._rss, self._util, self._vram = [], [], [], []
        self._process_count = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self._scan()
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=2)
        return False

    def _scan(self):
        """Procura processos novos: o runner só aparece quando o modelo é carregado."""
        for proc in psutil.process_iter(["name"]):
            if (proc.info["name"] or "").lower() in OLLAMA_NAMES and proc.pid not in self._procs:
                try:
                    proc.cpu_percent(None)  # a primeira leitura só marca o início da janela
                    self._procs[proc.pid] = proc
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

    def _sample(self):
        cpu = rss = 0.0
        alive = 0
        for pid, proc in list(self._procs.items()):
            try:
                cpu += proc.cpu_percent(None)
                rss += proc.memory_info().rss
                alive += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                del self._procs[pid]
        self._cpu.append(cpu)
        self._rss.append(rss / 1024 / 1024)
        self._process_count = max(self._process_count, alive)

        if self._gpu is not None:
            try:
                self._util.append(pynvml.nvmlDeviceGetUtilizationRates(self._gpu).gpu)
                self._vram.append(pynvml.nvmlDeviceGetMemoryInfo(self._gpu).used / 1024 / 1024)
            except pynvml.NVMLError:
                pass

    def _run(self):
        last = time.monotonic()
        stopped = False
        while not stopped:
            stopped = self._stop.wait(self._interval)
            now = time.monotonic()
            if not stopped or not self._cpu or now - last >= MIN_WINDOW:
                self._sample()
                last = now
            if not stopped:
                self._scan()

    def summary(self):
        """CPU é a soma dos processos do Ollama, dividida pelo número de núcleos."""
        cores = psutil.cpu_count()

        def avg(values):
            return sum(values) / len(values) if values else 0.0

        return {
            "collector_version": COLLECTOR_VERSION,
            "cpu_percent": {
                "peak": round(max(self._cpu, default=0.0) / cores, 2),
                "avg": round(avg(self._cpu) / cores, 2),
            },
            "gpu": {
                "util_percent": round(avg(self._util), 2),
                "util_peak_percent": max(self._util, default=0),
                "vram_used_MB": round(max(self._vram, default=0.0), 2),
            },
            "ollama_rss_MB": round(max(self._rss, default=0.0), 2),
            "ollama_processes": self._process_count,
            "samples": len(self._cpu),
        }
