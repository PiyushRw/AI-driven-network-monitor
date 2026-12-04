# =============================================================================
# AI-Driven Network Monitor — Docker image (headless / evaluation mode)
#
# Builds a slim image that can:
#   1. Run the offline regression suite (python -m unittest discover -v)
#   2. Run the CICIDS2017 benchmark (python flow_eval/evaluate_cicids.py ...)

#
# NOTE: The PyQt5 GUI (gui.py) requires a display and is NOT included here.
#       To run the dashboard locally, install from requirements.txt on the host.
# =============================================================================

# ── Base image ────────────────────────────────────────────────────────────────
FROM python:3.12-slim AS base

# Keeps Python from buffering stdout/stderr (essential for Docker logs)
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app


# ── Python dependencies ───────────────────────────────────────────────────────
COPY requirements-eval.txt .
RUN pip install --prefer-binary -r requirements-eval.txt

# ── Application code ──────────────────────────────────────────────────────────
COPY config.py collector.py detector.py simulator.py demo.py \
     engine.py mitigation.py storage.py test_*.py ./
COPY flow_eval/ ./flow_eval/

# ── Default command: headless self-test ───────────────────────────────────────
# Override at runtime:
#   docker run --rm ai-network-monitor python flow_eval/evaluate_cicids.py --help
CMD ["python", "-m", "unittest", "discover", "-v"]

# =============================================================================
# Build & run examples
# =============================================================================
# Build:
#   docker build -t ai-network-monitor .
#
# Headless self-test:
#   docker run --rm ai-network-monitor
#
# CICIDS2017 evaluation (mount your CSV directory):
#   docker run --rm \
#     -v "%cd%\flow_eval":/app/flow_eval \
#     -w /app/flow_eval \
#     ai-network-monitor \
#     python evaluate_cicids.py \
#       --train Monday-WorkingHours.pcap_ISCX.csv \
#       --test  Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
#       --fpr 0.05 --baseline
#
# Interactive shell:
#   docker run --rm -it ai-network-monitor bash
# =============================================================================
