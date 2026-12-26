"""Hardware detection, resource profiles (LITE/STANDARD/PERFORMANCE), and memory pressure.

Targets modest consumer hardware first (e.g., Windows 11, 16GB RAM, RTX 3050 6-8GB VRAM)
while scaling cleanly to 32GB+ workstations and CPU-only systems.
Never treats shared system RAM as equivalent to dedicated GPU VRAM.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from enum import StrEnum

import psutil
from pydantic import BaseModel


class ResourceProfileName(StrEnum):
    LITE = "lite"
    STANDARD = "standard"
    PERFORMANCE = "performance"


class HardwareInfo(BaseModel):
    os_name: str
    cpu_cores: int
    total_ram_gb: float
    available_ram_gb: float
    disk_free_gb: float
    gpu_name: str | None = None
    dedicated_vram_mb: int = 0
    used_vram_mb: int = 0
    free_vram_mb: int = 0
    gpu_utilization_percent: int | None = None
    has_nvidia_gpu: bool = False
    recommended_profile: ResourceProfileName = ResourceProfileName.LITE


class ResourceProfileConfig(BaseModel):
    name: ResourceProfileName
    memory_backend: str  # sqlite | qdrant
    max_loaded_models: int
    default_workers: int
    max_workers: int
    default_context_tokens: int
    max_context_tokens: int
    recommended_quantization: str
    on_demand_containers_only: bool
    disable_background_services: bool


RESOURCE_PROFILES: dict[ResourceProfileName, ResourceProfileConfig] = {
    ResourceProfileName.LITE: ResourceProfileConfig(
        name=ResourceProfileName.LITE,
        memory_backend="sqlite",
        max_loaded_models=1,
        default_workers=1,
        max_workers=2,
        default_context_tokens=4096,
        max_context_tokens=8192,
        recommended_quantization="7B-8B Q4_K_M",
        on_demand_containers_only=True,
        disable_background_services=True,
    ),
    ResourceProfileName.STANDARD: ResourceProfileConfig(
        name=ResourceProfileName.STANDARD,
        memory_backend="qdrant_optional",
        max_loaded_models=2,
        default_workers=2,
        max_workers=4,
        default_context_tokens=8192,
        max_context_tokens=16384,
        recommended_quantization="8B-14B Q4_K_M / Q5_K_M",
        on_demand_containers_only=True,
        disable_background_services=False,
    ),
    ResourceProfileName.PERFORMANCE: ResourceProfileConfig(
        name=ResourceProfileName.PERFORMANCE,
        memory_backend="qdrant",
        max_loaded_models=4,
        default_workers=4,
        max_workers=8,
        default_context_tokens=16384,
        max_context_tokens=32768,
        recommended_quantization="14B-32B Q5_K_M / FP16",
        on_demand_containers_only=False,
        disable_background_services=False,
    ),
}


class HardwareDetector:
    """Detects CPU, RAM, disk, and dedicated GPU VRAM."""

    @staticmethod
    def _detect_nvidia_vram() -> tuple[str | None, int, int, int, int | None]:
        try:
            proc = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=name,memory.total,memory.free,memory.used,utilization.gpu",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return None, 0, 0, 0, None
            line = proc.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 3:
                total, free = int(float(parts[1])), int(float(parts[2]))
                used = (
                    int(float(parts[3]))
                    if len(parts) >= 4 and parts[3].isdigit()
                    else max(0, total - free)
                )
                utilization = (
                    int(float(parts[4])) if len(parts) >= 5 and parts[4].isdigit() else None
                )
                return parts[0], total, free, used, utilization
        except Exception:
            pass
        return None, 0, 0, 0, None

    @classmethod
    def detect(cls, path: str = ".") -> HardwareInfo:
        vm = psutil.virtual_memory()
        disk = shutil.disk_usage(path)
        total_ram_gb = round(vm.total / (1024**3), 2)
        avail_ram_gb = round(vm.available / (1024**3), 2)
        disk_free_gb = round(disk.free / (1024**3), 2)
        gpu_name, total_vram, free_vram, used_vram, gpu_utilization = cls._detect_nvidia_vram()

        if total_ram_gb >= 48.0 and total_vram >= 12000:
            rec = ResourceProfileName.PERFORMANCE
        elif total_ram_gb >= 28.0 and (total_vram >= 8000 or total_vram == 0):
            rec = ResourceProfileName.STANDARD
        else:
            rec = ResourceProfileName.LITE

        return HardwareInfo(
            os_name=f"{platform.system()} {platform.release()}",
            cpu_cores=os.cpu_count() or 1,
            total_ram_gb=total_ram_gb,
            available_ram_gb=avail_ram_gb,
            disk_free_gb=disk_free_gb,
            gpu_name=gpu_name,
            dedicated_vram_mb=total_vram,
            used_vram_mb=used_vram,
            free_vram_mb=free_vram,
            gpu_utilization_percent=gpu_utilization,
            has_nvidia_gpu=gpu_name is not None,
            recommended_profile=rec,
        )


class MemoryPressureStatus(BaseModel):
    under_pressure: bool
    available_ram_gb: float
    free_vram_mb: int
    effective_max_workers: int
    effective_context_tokens: int
    action: str


class ResourceGovernor:
    """Enforces profile limits and degrades gracefully under memory pressure."""

    def __init__(self, profile: ResourceProfileName = ResourceProfileName.LITE) -> None:
        self.profile = RESOURCE_PROFILES[profile]

    def evaluate_pressure(
        self,
        *,
        available_ram_gb: float | None = None,
        free_vram_mb: int | None = None,
        has_gpu: bool | None = None,
    ) -> MemoryPressureStatus:
        if available_ram_gb is None or free_vram_mb is None or has_gpu is None:
            hw = HardwareDetector.detect()
            available_ram_gb = hw.available_ram_gb if available_ram_gb is None else available_ram_gb
            free_vram_mb = hw.free_vram_mb if free_vram_mb is None else free_vram_mb
            has_gpu = hw.has_nvidia_gpu if has_gpu is None else has_gpu

        ram_low = available_ram_gb < 2.5
        vram_low = has_gpu and free_vram_mb < 1500
        if ram_low or vram_low:
            return MemoryPressureStatus(
                under_pressure=True,
                available_ram_gb=available_ram_gb,
                free_vram_mb=free_vram_mb,
                effective_max_workers=1,
                effective_context_tokens=min(self.profile.default_context_tokens, 4096),
                action="throttle_to_single_worker_and_4k_context",
            )
        return MemoryPressureStatus(
            under_pressure=False,
            available_ram_gb=available_ram_gb,
            free_vram_mb=free_vram_mb,
            effective_max_workers=self.profile.max_workers,
            effective_context_tokens=self.profile.default_context_tokens,
            action="nominal",
        )
