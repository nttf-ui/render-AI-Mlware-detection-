"""
utils/model_loader.py
Loads all trained ML models from disk.
Models MUST be trained locally — pickle files are sklearn-version-specific.
Run:  python scripts/train_models.py
"""

import pickle
import logging
from pathlib import Path

logger = logging.getLogger("sentinel_ai.model_loader")

MODELS_DIR = Path(__file__).parent.parent / "trained_models"
_registry: dict = {}


def load_all_models():
    try:
        import sklearn, numpy
        logger.info(f"  scikit-learn {sklearn.__version__} | numpy {numpy.__version__}")
    except Exception:
        pass

    model_files = {
        "url_model":       "url_model.pkl",
        "url_vectorizer":  "url_vectorizer.pkl",
        "text_model":      "text_model.pkl",
        "text_vectorizer": "text_vectorizer.pkl",
        "behavior_model":  "behavior_model.pkl",
    }

    for key, filename in model_files.items():
        path = MODELS_DIR / filename
        if not path.exists():
            logger.warning(f"  ✘ {filename} missing — run: python scripts/train_models.py")
            _registry[key] = None
            continue
        try:
            with open(path, "rb") as f:
                _registry[key] = pickle.load(f)
            logger.info(f"  ✔ Loaded {filename}")
        except Exception as e:
            logger.error(
                f"  ✘ Cannot load {filename}: {e}\n"
                "     → sklearn version mismatch. Fix: python scripts/train_models.py"
            )
            _registry[key] = None

    ok = sum(1 for v in _registry.values() if v is not None)
    total = len(_registry)
    if ok == total:
        logger.info(f"  ✅ All {total} models loaded.")
    else:
        logger.warning(f"  ⚠️  {ok}/{total} models loaded. Run scripts/train_models.py to retrain.")


def get(key: str):
    return _registry.get(key)
