"""L2 CPU ONNX prompt-injection classifier executed in a bounded thread pool."""

import asyncio
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import onnxruntime as ort
from numpy.typing import NDArray

from aegis.guard.contracts import GuardrailError

_ASSETS_DIR = Path(__file__).resolve().parent / "assets"
DEFAULT_ONNX_MODEL_PATH = _ASSETS_DIR / "injection_classifier.onnx"
DEFAULT_CLASSIFIER_CONFIG_PATH = _ASSETS_DIR / "classifier_config.json"
DEFAULT_FEATURE_DIM = 4096

_WORD_RE = re.compile(r"\w+", re.UNICODE)


def _hash_feature(token: str, *, dim: int) -> tuple[int, float]:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    val = int.from_bytes(digest, "little", signed=False)
    idx = val % dim
    sign = 1.0 if ((val >> 63) == 0) else -1.0
    return idx, sign


def featurize_texts(
    texts: tuple[str, ...],
    *,
    dim: int = DEFAULT_FEATURE_DIM,
) -> NDArray[np.float32]:
    """Convert candidate text views into L2-normalized signed hashed n-gram vectors."""
    if not texts:
        return np.zeros((0, dim), dtype=np.float32)

    matrix = np.zeros((len(texts), dim), dtype=np.float32)
    for row_idx, raw_text in enumerate(texts):
        lowered = raw_text.lower().strip()
        if not lowered:
            continue

        words = _WORD_RE.findall(lowered)
        for word in words:
            idx, sign = _hash_feature(f"w1:{word}", dim=dim)
            matrix[row_idx, idx] += np.float32(sign * 1.4)

        for i in range(len(words) - 1):
            idx, sign = _hash_feature(f"w2:{words[i]}_{words[i + 1]}", dim=dim)
            matrix[row_idx, idx] += np.float32(sign * 1.8)

        compact = f"^{lowered}$"
        for n in (3, 4, 5):
            if len(compact) >= n:
                for pos in range(len(compact) - n + 1):
                    gram = compact[pos : pos + n]
                    idx, sign = _hash_feature(f"c{n}:{gram}", dim=dim)
                    matrix[row_idx, idx] += np.float32(sign * 0.7)

        norm = float(np.linalg.norm(matrix[row_idx]))
        if norm > 0.0:
            matrix[row_idx] /= np.float32(norm)

    return matrix


class OnnxInjectionClassifier:
    """Thread-bounded ONNX Runtime prompt-injection classifier loaded once at startup."""

    def __init__(
        self,
        *,
        model_path: Path | None = None,
        config_path: Path | None = None,
        max_workers: int = 2,
        timeout_seconds: float = 2.0,
        simulate_failure: bool = False,
    ) -> None:
        """Load ONNX session once on CPU and configure bounded worker pool."""
        self._model_path = model_path or DEFAULT_ONNX_MODEL_PATH
        self._config_path = config_path or DEFAULT_CLASSIFIER_CONFIG_PATH
        self._timeout_seconds = timeout_seconds
        self._simulate_failure = simulate_failure
        self._feature_dim = DEFAULT_FEATURE_DIM
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="aegis-l2-onnx",
        )

        expected_sha256: str | None = None
        if self._config_path.is_file():
            cfg = json.loads(self._config_path.read_text(encoding="utf-8"))
            if isinstance(cfg, dict):
                self._feature_dim = int(cfg.get("feature_dim", DEFAULT_FEATURE_DIM))
                sha_raw = cfg.get("model_sha256")
                if isinstance(sha_raw, str) and sha_raw:
                    expected_sha256 = sha_raw

        self._session: ort.InferenceSession | None = None
        if not simulate_failure:
            if not self._model_path.is_file():
                raise GuardrailError(f"L2 ONNX classifier artifact missing at {self._model_path}.")
            model_bytes = self._model_path.read_bytes()
            if expected_sha256 is not None:
                actual_sha256 = hashlib.sha256(model_bytes).hexdigest()
                if actual_sha256 != expected_sha256:
                    raise GuardrailError("L2 ONNX classifier checksum verification failed.")

            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1
            self._session = ort.InferenceSession(
                model_bytes,
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            self._input_name = str(self._session.get_inputs()[0].name)
            self._output_name = str(self._session.get_outputs()[0].name)
        else:
            self._input_name = "features"
            self._output_name = "probability"

    def close(self) -> None:
        """Shutdown bounded thread pool cleanly during service teardown."""
        self._executor.shutdown(wait=False, cancel_futures=True)

    def predict_sync(self, views: tuple[str, ...]) -> float:
        """Score normalized candidate text views synchronously on CPU."""
        if self._simulate_failure or self._session is None:
            raise GuardrailError("L2 ONNX prompt-injection classifier is unavailable.")
        if not views:
            return 0.0

        features = featurize_texts(views, dim=self._feature_dim)
        outputs = self._session.run([self._output_name], {self._input_name: features})
        probs = np.asarray(outputs[0], dtype=np.float32)
        return float(np.max(probs))

    async def score_async(self, views: tuple[str, ...]) -> float:
        """Execute L2 ONNX inference on bounded CPU pool with fail-closed timeout."""
        if self._simulate_failure or self._session is None:
            raise GuardrailError("L2 ONNX prompt-injection classifier failed safely.")
        loop = asyncio.get_running_loop()
        try:
            return await asyncio.wait_for(
                loop.run_in_executor(self._executor, self.predict_sync, views),
                timeout=self._timeout_seconds,
            )
        except TimeoutError as exc:
            raise GuardrailError("L2 ONNX classifier inference timed out.") from exc
        except GuardrailError:
            raise
        except Exception as exc:
            raise GuardrailError("L2 ONNX classifier execution failed.") from exc
