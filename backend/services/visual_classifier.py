"""
Lightweight zero-shot visual context classifier for camera preview screenshots.

Uses SigLIP 2 Base (`google/siglip2-base-patch16-224`) by default (also compatible
with SigLIP / CLIP checkpoints). Heavy ML libraries (`torch`, `transformers`, `PIL`)
are imported lazily only when classification actually runs so the core API server
and Docker image stay slim.
"""

import importlib.util
import io
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from backend.config import settings

logger = logging.getLogger("worldcams.visual_classifier")

# Ordered predefined visual context catalog.
# SigLIP 2 expects lowercase prompts with padding="max_length", max_length=64.
VISUAL_CONTEXTS: List[Dict[str, Any]] = [
    {
        "id": "street_road",
        "label": "Street & Road",
        "prompts": [
            "a paved street with buildings",
            "a highway road with lanes",
            "cars driving on an asphalt road",
            "outdoor crosswalk and sidewalk along a street",
            "rural country road",
            "snowy residential street or winter road",
            "a snowy highway or country road",
        ],
    },
    {
        "id": "parking_lot",
        "label": "Parking Lot",
        "prompts": [
            "a paved outdoor parking lot with painted parking spaces",
            "multiple parked cars lined up in a parking lot",
            "an indoor concrete parking garage",
            "a residential house driveway with a parked car",
        ],
    },
    {
        "id": "building_exterior",
        "label": "Building Exterior",
        "prompts": [
            "outside a building exterior and yard",
            "house exterior front yard and gate",
            "building entrance door and steps",
            "backyard garden patio and fence",
            "building facade or rooftop view",
            "outdoor swimming pool patio courtyard",
        ],
    },
    {
        "id": "indoor_office",
        "label": "Office / Workspace",
        "prompts": [
            "an office room with desks and chairs",
            "computer monitors on office desks",
            "conference meeting room with table",
            "indoor workplace or reception desk",
        ],
    },
    {
        "id": "shop_retail",
        "label": "Shop / Retail",
        "prompts": [
            "inside a retail shop or store",
            "supermarket or retail store aisles",
            "restaurant cafe or bar interior",
            "store checkout counter with shelves",
        ],
    },
    {
        "id": "warehouse_industrial",
        "label": "Warehouse / Industrial",
        "prompts": [
            "a warehouse with storage racks and pallets",
            "factory industrial machinery floor",
            "workshop garage with tools and equipment",
            "outdoor construction site",
            "scrapyard or industrial yard",
            "an outdoor solar power panel farm field",
            "industrial factory smokestacks and metal refinery plant",
            "indoor server rack room or industrial electrical cabinets",
        ],
    },
    {
        "id": "residential_interior",
        "label": "Home Interior",
        "prompts": [
            "living room with sofa",
            "furnished bedroom or home kitchen",
            "inside a residential house apartment",
            "dining table and chairs indoors",
        ],
    },
    {
        "id": "hallway_lobby",
        "label": "Hallway / Lobby",
        "prompts": [
            "an indoor hallway or corridor",
            "indoor staircase and landing",
            "building lobby glass entrance",
            "elevator doors hallway",
        ],
    },
    {
        "id": "nature_landscape",
        "label": "Nature / Landscape",
        "prompts": [
            "trees and forest",
            "mountains and sky",
            "green field or park",
            "foggy overcast mountains or green hills",
            "snowy winter landscape hills and trees",
            "a greenhouse or garden with plants",
        ],
    },
    {
        "id": "water_beach",
        "label": "Beach / Coast / Water",
        "prompts": [
            "beach and ocean waves",
            "ocean bay coastline or rocky sea shore",
            "calm ocean waves or beach under cloudy sky",
            "harbor marina with boats",
            "lake river water",
            "swimming pool",
        ],
    },
    {
        "id": "public_square",
        "label": "Public Square / Plaza",
        "prompts": [
            "town square plaza",
            "city skyline buildings",
            "pedestrians in public park",
            "outdoor public area",
            "outdoor sports stadium or athletic field",
        ],
    },
    {
        "id": "animals_farm",
        "label": "Animals / Farm",
        "prompts": [
            "farm animals cows horses",
            "barn or stable",
            "dogs cats pets",
            "birds or wildlife",
            "barn or enclosure with farm animals or pets",
        ],
    },
    {
        "id": "night_ir",
        "label": "Night Vision (IR)",
        "prompts": [
            "grainy black and white infrared glare cctv frame",
            "pitch dark outdoor night view with glowing headlights",
            "dim infrared night vision silhouettes with heavy noise",
        ],
    },
    {
        "id": "dark_blank",
        "label": "Dark / Blank / No Signal",
        "prompts": [
            "solid black screen",
            "solid blue no signal screen",
            "blank empty frame",
            "tv color bars test pattern",
        ],
    },
    {
        "id": "login_ui",
        "label": "UI / Displays / Signage",
        "prompts": [
            "screenshot of a web browser login page with username and password fields",
            "screenshot of a computer software graphical user interface desktop window",
            "screenshot of a software settings dialog or router admin web page",
            "screenshot of a digital control panel dashboard or server error screen",
        ],
    },
    {
        "id": "multi_grid",
        "label": "Multi-Cam Grid (DVR)",
        "prompts": [
            "a 4 panel or 9 panel collage of different surveillance camera feeds",
            "four panel split screen dvr surveillance monitor collage",
            "nine panel security camera grid display",
        ],
    },
]

VISUAL_CONTEXT_LABELS: Dict[str, str] = {c["id"]: c["label"] for c in VISUAL_CONTEXTS}
VISUAL_CONTEXT_LABELS["other"] = "Other / Unclear"


def get_visual_context_label(slug: Optional[str]) -> str:
    """Map a visual context slug to its human-readable label."""
    if not slug:
        return "Unclassified"
    if slug in VISUAL_CONTEXT_LABELS:
        return VISUAL_CONTEXT_LABELS[slug]
    return slug.replace("_", " ").title()


def get_visual_context_catalog() -> List[Dict[str, str]]:
    """Return ordered list of all visual context categories (id + label)."""
    items = [{"id": c["id"], "label": c["label"]} for c in VISUAL_CONTEXTS]
    items.append({"id": "other", "label": VISUAL_CONTEXT_LABELS["other"]})
    return items


def _unwrap_feature_tensor(feats: Any) -> Any:
    """Handle both raw Tensor and BaseModelOutputWithPooling in transformers 5.x."""
    if hasattr(feats, "pooler_output") and feats.pooler_output is not None:
        return feats.pooler_output
    if hasattr(feats, "last_hidden_state") and feats.last_hidden_state is not None:
        return feats.last_hidden_state[:, 0]
    if isinstance(feats, (tuple, list)) and len(feats) > 0:
        return feats[0]
    return feats


class VisualContextClassifier:
    """
    Lazy-loaded zero-shot image classifier using SigLIP 2 / SigLIP / CLIP.
    Precomputes normalized per-class text embeddings once so image classification
    is a fast batched vision-encoder forward pass + matrix multiply.
    """

    def __init__(
        self,
        model_name: Optional[str] = None,
        device: Optional[str] = None,
        min_score: Optional[float] = None,
        enhance_low_light: bool = True,
        scene_first: bool = True,
    ):
        self.model_name = model_name or settings.VISUAL_CLASSIFIER_MODEL
        self.requested_device = (device or settings.VISUAL_CLASSIFIER_DEVICE or "auto").strip().lower()
        self.min_score = (
            float(min_score)
            if min_score is not None
            else float(settings.VISUAL_CLASSIFIER_MIN_SCORE)
        )
        self.enhance_low_light = bool(enhance_low_light)
        self.scene_first = bool(scene_first)
        self._load_lock = threading.Lock()
        self._loaded = False
        self._torch: Any = None
        self._np: Any = None
        self._model: Any = None
        self._processor: Any = None
        self._device: str = "cpu"
        self._dtype: Any = None
        self._text_embeds: Any = None
        self._class_prompt_slices: List[Tuple[int, int]] = []
        self._use_sigmoid: bool = True
        # When scene_first=True, night_ir and dark_blank never compete inside softmax:
        # dark_blank is detected deterministically from pixels, and night_ir is the
        # low-luma / low-chroma fallback when no semantic scene reaches threshold.
        self._active_contexts: List[Dict[str, Any]] = (
            [c for c in VISUAL_CONTEXTS if c["id"] not in ("night_ir", "dark_blank")]
            if self.scene_first
            else list(VISUAL_CONTEXTS)
        )
        self._class_ids: List[str] = [c["id"] for c in self._active_contexts]
        self._multi_grid_idx: Optional[int] = (
            self._class_ids.index("multi_grid") if "multi_grid" in self._class_ids else None
        )
        self._pil_image: Any = None
        self._pil_stat: Any = None

    @staticmethod
    def is_available() -> bool:
        """Return True if optional ML dependencies are installed in the active Python env."""
        return all(
            importlib.util.find_spec(mod) is not None
            for mod in ("torch", "transformers", "PIL", "numpy")
        )

    def _ensure_pil(self) -> None:
        if self._pil_image is not None and self._np is not None:
            return
        import numpy as np
        from PIL import Image, ImageFile, ImageStat

        ImageFile.LOAD_TRUNCATED_IMAGES = True
        self._pil_image = Image
        self._pil_stat = ImageStat
        self._np = np

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._load_lock:
            if self._loaded:
                return

            if not self.is_available():
                raise RuntimeError(
                    "Optional ML dependencies are not installed. "
                    "Install them with: pip install -r requirements-ml.txt"
                )

            import torch
            from transformers import AutoModel, AutoProcessor

            self._ensure_pil()
            self._torch = torch

            if self.requested_device == "auto":
                self._device = "cuda" if torch.cuda.is_available() else "cpu"
            elif self.requested_device.startswith("cuda") and not torch.cuda.is_available():
                logger.warning("CUDA requested but unavailable; falling back to CPU.")
                self._device = "cpu"
            else:
                self._device = self.requested_device

            self._dtype = torch.float16 if self._device.startswith("cuda") else torch.float32
            logger.info(
                f"Loading visual context model '{self.model_name}' on {self._device} ({self._dtype})..."
            )

            processor = AutoProcessor.from_pretrained(self.model_name)
            model = AutoModel.from_pretrained(self.model_name, dtype=self._dtype)
            model.to(self._device)
            model.eval()

            self._use_sigmoid = hasattr(model, "logit_bias") and model.logit_bias is not None

            # Precompute individual L2-normalized prompt embeddings once; inference takes
            # max score across each class's focused prompts to avoid multi-concept dilution.
            all_prompt_embeds = []
            prompt_slices: List[Tuple[int, int]] = []
            with torch.inference_mode():
                for ctx in self._active_contexts:
                    prompts = []
                    for p in ctx["prompts"]:
                        if not p:
                            continue
                        clean_p = str(p).strip().lower()
                        if self._use_sigmoid and not clean_p.startswith("this is "):
                            if clean_p.startswith(("screenshot ", "a screenshot ")):
                                clean_p = clean_p if clean_p.startswith("a ") else f"this is a {clean_p}"
                            else:
                                clean_p = f"this is a photo of {clean_p}"
                            if not clean_p.endswith("."):
                                clean_p = f"{clean_p}."
                        prompts.append(clean_p)
                    try:
                        text_inputs = processor(
                            text=prompts,
                            padding="max_length",
                            max_length=64,
                            truncation=True,
                            return_tensors="pt",
                        )
                    except TypeError:
                        text_inputs = processor(
                            text=prompts,
                            padding=True,
                            truncation=True,
                            return_tensors="pt",
                        )
                    text_inputs = {k: v.to(self._device) for k, v in text_inputs.items()}
                    raw_feats = model.get_text_features(**text_inputs)
                    t_feats = _unwrap_feature_tensor(raw_feats).float()
                    t_feats = t_feats / t_feats.norm(dim=-1, keepdim=True).clamp(min=1e-8)
                    start_idx = len(all_prompt_embeds)
                    all_prompt_embeds.extend(t_feats.unbind(dim=0))
                    prompt_slices.append((start_idx, len(all_prompt_embeds)))

            self._class_prompt_slices = prompt_slices
            self._text_embeds = torch.stack(all_prompt_embeds, dim=0).to(
                device=self._device, dtype=self._dtype
            )
            self._processor = processor
            self._model = model
            self._loaded = True
            logger.info(
                f"Visual context classifier ready ({len(self._class_ids)} classes, "
                f"mode={'sigmoid' if self._use_sigmoid else 'softmax'}, device={self._device})."
            )

    def _has_split_screen_seams(self, luma: Any) -> int:
        """
        Return axis-aligned split-screen seam score for DVR/NVR multi-cam grids:
        0 = no split seams, 1 = single center split (e.g. 1x2 dual cam), 2 = multi-axis 2x2+ grid.
        Restricted to central [14%..86%] so circular 360 fisheyes and corner borders do not trigger.
        """
        np = self._np
        h, w = luma.shape
        if h < 48 or w < 48:
            return 0

        # Restrict sampling to central [14%..86%] so dark circular fisheye corners do not fake borders.
        y0, y1 = int(h * 0.14), int(h * 0.86)
        x0, x1 = int(w * 0.14), int(w * 0.86)
        if (y1 - y0) < 24 or (x1 - x0) < 24:
            return 0

        def _count_axis_seams(step_profile: Any, line_rough: Any, jump_frac: Any, length: int) -> int:
            hits = 0
            for frac in (0.5, 1.0 / 3.0, 2.0 / 3.0, 0.25, 0.75):
                center = int(round(length * frac))
                if center < 18 or center > length - 19:
                    continue
                lo_c = max(4, center - 5)
                hi_c = min(length - 4, center + 6)
                peak_idx = lo_c + int(np.argmax(step_profile[lo_c:hi_c]))
                peak_val = float(step_profile[peak_idx])
                j_frac = float(jump_frac[peak_idx])

                left_bg = step_profile[max(4, center - 16):max(4, center - 7)]
                right_bg = step_profile[min(length - 4, center + 8):min(length - 4, center + 17)]
                bg_vals = np.concatenate([left_bg, right_bg])
                if bg_vals.size == 0:
                    continue
                base = float(np.median(bg_vals))

                min_rough = float(np.min(line_rough[max(4, center - 4):min(length - 4, center + 5)]))
                strong_step = peak_val >= 11.5 and peak_val >= max(base * 2.0, base + 6.5) and j_frac >= 0.42
                thin_divider = min_rough < 2.5 and j_frac >= 0.35 and peak_val >= max(8.0, base * 1.65)
                if strong_step or thin_divider:
                    hits += 1
            return hits

        row_step = np.zeros(h, dtype=np.float32)
        row_jump_frac = np.zeros(h, dtype=np.float32)
        row_rough = np.full(h, 999.0, dtype=np.float32)
        diff_y = np.abs(luma[6:h, x0:x1] - luma[0:h - 6, x0:x1])
        row_step[3:h - 3] = diff_y.mean(axis=1)
        row_jump_frac[3:h - 3] = (diff_y > 10.0).mean(axis=1)
        row_rough[3:h - 3] = np.abs(np.diff(luma[3:h - 3, x0:x1], axis=1)).mean(axis=1)

        col_step = np.zeros(w, dtype=np.float32)
        col_jump_frac = np.zeros(w, dtype=np.float32)
        col_rough = np.full(w, 999.0, dtype=np.float32)
        diff_x = np.abs(luma[y0:y1, 6:w] - luma[y0:y1, 0:w - 6])
        col_step[3:w - 3] = diff_x.mean(axis=0)
        col_jump_frac[3:w - 3] = (diff_x > 10.0).mean(axis=0)
        col_rough[3:w - 3] = np.abs(np.diff(luma[y0:y1, 3:w - 3], axis=0)).mean(axis=0)

        h_hits = _count_axis_seams(row_step, row_rough, row_jump_frac, h)
        v_hits = _count_axis_seams(col_step, col_rough, col_jump_frac, w)
        if (h_hits >= 1 and v_hits >= 1) or h_hits >= 2 or v_hits >= 2:
            return 2
        if h_hits >= 1 or v_hits >= 1:
            return 1
        return 0

    def _decode_for_batch(
        self, raw_bytes: bytes
    ) -> Tuple[Optional[Any], Optional[Any], bool, int, Optional[Tuple[str, float]]]:
        """
        Decode image bytes safely to RGB PIL Image + optional low-light view + geometric/luma flags.
        Returns `(pil_img, enh_img, is_real_night, seam_score, shortcut_result)`.
        """
        self._ensure_pil()
        np = self._np
        if not raw_bytes:
            return None, None, False, 0, ("other", 0.0)
        try:
            with self._pil_image.open(io.BytesIO(raw_bytes)) as img:
                if getattr(img, "is_animated", False):
                    img.seek(0)
                rgb = img.convert("RGB")
                rgb.load()
        except Exception:
            return None, None, False, 0, ("other", 0.0)

        try:
            arr = np.asarray(rgb, dtype=np.float32)
            luma = 0.299 * arr[..., 0] + 0.587 * arr[..., 1] + 0.114 * arr[..., 2]
            h, w = luma.shape
            center = (
                luma[int(h * 0.12):int(h * 0.88), int(w * 0.12):int(w * 0.88)]
                if (h >= 16 and w >= 16)
                else luma
            )
            p5, p95 = np.percentile(center, [5, 95])
            med = float(np.median(center))
            near_med_ratio = float(np.mean(np.abs(center - med) <= 3.0))
            center_std = float(center.std())
            if (
                center_std < 4.5
                or (p95 - p5) < 10.0
                or (near_med_ratio > 0.90 and (center_std < 18.0 or med > 45.0))
            ):
                try:
                    rgb.close()
                except Exception:
                    pass
                return None, None, True, 0, ("dark_blank", 0.99)

            mean_luma = float(luma.mean())
            # Require actual darkness so bright overcast/snow landscapes never land in night_ir
            chroma = float((arr.max(axis=2) - arr.min(axis=2)).mean())
            is_real_night = (mean_luma < 85.0) or (chroma < 6.0 and mean_luma < 115.0)
            seam_score = self._has_split_screen_seams(luma)

            enh_img = None
            if self.enhance_low_light and (mean_luma < 92.0 or (p95 - p5) < 75.0):
                lo, hi = np.percentile(luma, [2, 98])
                span = max(float(hi - lo), 12.0)
                scaled = np.clip((arr - lo) / span, 0.0, 1.0)
                lifted = (np.power(scaled, 0.72) * 255.0).astype(np.uint8)
                enh_img = self._pil_image.fromarray(lifted, mode="RGB")

            return rgb, enh_img, is_real_night, seam_score, None
        except Exception:
            return rgb, None, False, 0, None

    def _decode_image_with_meta(
        self, raw_bytes: bytes
    ) -> Tuple[Optional[Any], Optional[Any], bool, Optional[Tuple[str, float]]]:
        """
        Backward-compatible 4-tuple decode helper returning
        `(pil_img, enh_img, is_real_night, shortcut_result)`.
        """
        rgb, enh_img, is_real_night, _, shortcut = self._decode_for_batch(raw_bytes)
        return rgb, enh_img, is_real_night, shortcut

    def _decode_image(self, raw_bytes: bytes) -> Tuple[Optional[Any], Optional[Tuple[str, float]]]:
        """Backward-compatible helper returning `(pil_img, shortcut_result)`."""
        rgb, enh, _, shortcut = self._decode_image_with_meta(raw_bytes)
        if enh is not None:
            try:
                enh.close()
            except Exception:
                pass
        return rgb, shortcut

    def _encode_image_cosines(self, imgs: List[Any], text_embeds_f: Any) -> Any:
        torch = self._torch
        inputs = self._processor(images=imgs, return_tensors="pt")
        proc_inputs = {}
        for k, v in inputs.items():
            if k == "pixel_values":
                proc_inputs[k] = v.to(device=self._device, dtype=self._dtype)
            else:
                proc_inputs[k] = v.to(device=self._device)

        raw_img_feats = self._model.get_image_features(**proc_inputs)
        img_feats = _unwrap_feature_tensor(raw_img_feats).float()
        img_feats = img_feats / img_feats.norm(dim=-1, keepdim=True).clamp(min=1e-8)
        return img_feats @ text_embeds_f.T

    def classify_bytes_batch(
        self,
        raw_images: List[bytes],
        batch_size: int = 128,
        num_workers: int = 6,
    ) -> List[Tuple[str, float]]:
        """
        Classify a list of raw image byte blobs into `(visual_context_slug, confidence_score)`.
        Uses closed-set temperature-scaled softmax over per-class max cosine similarities,
        plus pixel-level dark/blank & split-screen seam gating, and dual-view luma lifting.
        """
        if not raw_images:
            return []

        self._ensure_loaded()
        torch = self._torch
        n = len(raw_images)
        results: List[Tuple[str, float]] = [("other", 0.0)] * n

        # Decode images in parallel (CPU-bound PIL/NumPy work overlaps cleanly)
        if n > 4 and num_workers > 1:
            with ThreadPoolExecutor(max_workers=num_workers) as pool:
                decoded = list(pool.map(self._decode_for_batch, raw_images))
        else:
            decoded = [self._decode_for_batch(b) for b in raw_images]

        valid_entries: List[Tuple[int, Any, Optional[Any], bool, int]] = []
        for idx, (pil_img, enh_img, is_real_night, seam_score, shortcut) in enumerate(decoded):
            if shortcut is not None:
                results[idx] = shortcut
            elif pil_img is not None:
                valid_entries.append((idx, pil_img, enh_img, is_real_night, seam_score))

        if not valid_entries:
            return results

        step = max(1, int(batch_size))
        softmax_temp = 45.0
        with torch.inference_mode():
            text_embeds_f = self._text_embeds.float()

            for start in range(0, len(valid_entries), step):
                batch = valid_entries[start:start + step]
                chunk_raw = [b[1] for b in batch]
                prompt_cos = self._encode_image_cosines(chunk_raw, text_embeds_f)

                # Second view (luminance-lifted) only for dark / low-contrast frames in this batch
                enh_sub_idxs = [i for i, b in enumerate(batch) if b[2] is not None]
                if enh_sub_idxs:
                    enh_imgs = [batch[i][2] for i in enh_sub_idxs]
                    enh_cos = self._encode_image_cosines(enh_imgs, text_embeds_f)
                    idx_tensor = torch.tensor(enh_sub_idxs, device=prompt_cos.device, dtype=torch.long)
                    prompt_cos[idx_tensor] = torch.maximum(prompt_cos[idx_tensor], enh_cos)

                # Reduce per-prompt cosine similarities to per-class max cosine
                cls_cos = torch.stack(
                    [prompt_cos[:, s:e].max(dim=1).values for s, e in self._class_prompt_slices],
                    dim=1,
                )

                # Require pixel-level DVR split-screen seams for multi_grid to prevent texture false positives:
                # 0 seams -> block multi_grid; 1 center split (e.g. 1x2 dual cam) -> require strong cosine >= 0.150.
                if self._multi_grid_idx is not None:
                    mg_idx = self._multi_grid_idx
                    mask_idxs = [
                        i
                        for i, b in enumerate(batch)
                        if (b[4] == 0) or (b[4] == 1 and float(cls_cos[i, mg_idx]) < 0.150)
                    ]
                    if mask_idxs:
                        mask_t = torch.tensor(mask_idxs, device=cls_cos.device, dtype=torch.long)
                        cls_cos[mask_t, mg_idx] = -1.0

                cls_probs = torch.softmax(cls_cos * softmax_temp, dim=1)
                top_probs, top_indices = cls_probs.max(dim=-1)
                top_cos = cls_cos[torch.arange(len(batch), device=cls_cos.device), top_indices]

                probs_cpu = top_probs.cpu().tolist()
                cos_cpu = top_cos.cpu().tolist()
                indices_cpu = top_indices.cpu().tolist()

                for (out_idx, raw_im, enh_im, is_real_night, _), cls_i, cos_val, prob_val in zip(
                    batch, indices_cpu, cos_cpu, probs_cpu
                ):
                    c_val = float(cos_val)
                    p_val = float(prob_val)
                    is_weak = (c_val < self.min_score) or (c_val < 0.075 and p_val < 0.28)
                    if is_weak:
                        fallback_lbl = "night_ir" if (self.scene_first and is_real_night) else "other"
                        results[out_idx] = (fallback_lbl, round(max(0.0, c_val), 4))
                    else:
                        results[out_idx] = (self._class_ids[int(cls_i)], round(p_val, 4))

                    try:
                        raw_im.close()
                    except Exception:
                        pass
                    if enh_im is not None:
                        try:
                            enh_im.close()
                        except Exception:
                            pass

        return results


visual_classifier = VisualContextClassifier()
