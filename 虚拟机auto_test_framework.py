from __future__ import annotations

import argparse
import csv
import importlib.util
import inspect
import json
import math
import os
import statistics
import sys
import time
import warnings
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

import matplotlib.pyplot as plt
plt.rcParams["font.family"] = "sans-serif"
plt.rcParams["font.sans-serif"] = ["Noto Sans CJK SC", "Noto Sans CJK JP", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
# ============================================================
# 用户需要优先检查和按本机环境修改的配置
# ============================================================

ROOT_DIR = Path(__file__).resolve().parent
SYMMETRIC_MODULE_PATH = ROOT_DIR / "symmetric_primitives2.py"
# 若你的文件名不同（例如 asymmetric_primitives2.py），直接改这里
ASYMMETRIC_MODULE_PATH = ROOT_DIR / "asymmetric_primitives2.py"

KEY_DIR = ROOT_DIR / "generated_keys"
OUTPUT_DIR = ROOT_DIR / "framework_outputs"

# 微基准参数
MICRO_SYM_LENGTHS = [16, 64, 256, 1024, 4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024]
MICRO_ASYM_DIGEST_LENGTHS = [16, 20, 28, 32, 48, 64]
MICRO_SYM_RUNTIME_SECONDS = 6.0
MICRO_ASYM_REPEAT = 100
MICRO_WARMUP = 20

# 场景化实验参数
IOT_LENGTHS = [16, 64, 256, 1024]
CLOUD_LENGTHS = [64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024]
BLOCKCHAIN_DIGEST_LEN = 32

IOT_CYCLES = 50
CLOUD_TOTAL_INPUT_BYTES = 200 * 1024 * 1024
BLOCKCHAIN_TOTAL_OPS = 100     # 1 sign + 9 verify = 10 ops = 1 cycle

CLOUD_CONCURRENCY_WORKERS = [1, 2, 4, 8]
CLOUD_CONCURRENCY_LENGTH = 1024 * 1024
CLOUD_CONCURRENCY_TOTAL_INPUT_BYTES = 200 * 1024 * 1024

# 资源约束：这里默认只做核心绑定。CPU 50% 配额的“真正实现”请替换 apply_cpu_quota_placeholder。
IOT_CPU_AFFINITY_CORES = [0]
IOT_CPU_QUOTA_PERCENT = 50

# 图表规则：严格对应论文口径
CHART_SPECS: Dict[str, List[Dict[str, Any]]] = {
    "micro_symmetric": [
        {"metric": "throughput_mb_s", "chart": "line", "xlabel": "报文长度", "ylabel": "数据吞吐率 (MB/s)", "series": "algorithm", "split": "operation"},
        {"metric": "mean_wall_ms", "chart": "line", "xlabel": "报文长度", "ylabel": "平均时延 (ms)", "series": "algorithm", "split": "operation"},
        {"metric": "p95_wall_ms", "chart": "line", "xlabel": "报文长度", "ylabel": "P95时延 (ms)", "series": "algorithm", "split": "operation"},
        {"metric": "cpu_time_cost_ms_per_mb", "chart": "line", "xlabel": "报文长度", "ylabel": "单位数据量CPU时间成本 (ms/MB)", "series": "algorithm", "split": "operation"},
        {"metric": "mean_peak_rss_mib", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "RSS内存占用 (MiB)", "series": "algorithm", "split": "operation"},
    ],
    "micro_asymmetric": [
        {"metric": "throughput_ops_s", "chart": "grouped_bar", "xlabel": "预摘要长度", "ylabel": "操作吞吐率 (ops/s)", "series": "algorithm", "split": "operation"},
        {"metric": "mean_wall_ms", "chart": "grouped_bar", "xlabel": "预摘要长度", "ylabel": "平均时延 (ms)", "series": "algorithm", "split": "operation"},
        {"metric": "cpu_time_cost_ms_per_op", "chart": "grouped_bar", "xlabel": "预摘要长度", "ylabel": "单位操作CPU时间成本 (ms/op)", "series": "algorithm", "split": "operation"},
        {"metric": "mean_peak_rss_mib", "chart": "grouped_bar", "xlabel": "预摘要长度", "ylabel": "RSS内存占用 (MiB)", "series": "algorithm", "split": "operation"},
    ],
    "scenario_iot": [
        {"metric": "mean_cycle_latency_ms", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "周期平均时延 (ms/cycle)", "series": "algorithm"},
        {"metric": "p95_cycle_latency_ms", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "周期P95时延 (ms/cycle)", "series": "algorithm"},
        {"metric": "cpu_time_cost_ms_per_mb", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "单位数据量CPU时间成本 (ms/MB)", "series": "algorithm"},
        {"metric": "mean_cycle_rss_mib", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "RSS内存占用 (MiB)", "series": "algorithm"},
    ],
    "scenario_cloud": [
        {"metric": "throughput_mb_s", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "数据吞吐率 (MB/s)", "series": "algorithm"},
        {"metric": "cpu_time_cost_ms_per_mb", "chart": "grouped_bar", "xlabel": "报文长度", "ylabel": "单位数据量CPU时间成本 (ms/MB)", "series": "algorithm"},
    ],
    "scenario_cloud_concurrency": [
        {"metric": "relative_speedup", "chart": "line", "xlabel": "并发数", "ylabel": "相对加速比", "series": "algorithm"},
    ],
    "scenario_blockchain": [
        {"metric": "mean_cycle_latency_ms", "chart": "grouped_bar", "xlabel": "算法", "ylabel": "周期平均时延 (ms/cycle)", "series": "algorithm"},
        {"metric": "cycle_throughput_s", "chart": "grouped_bar", "xlabel": "算法", "ylabel": "周期吞吐率 (cycle/s)", "series": "algorithm"},
        {"metric": "cpu_time_cost_ms_per_cycle", "chart": "grouped_bar", "xlabel": "算法", "ylabel": "单位周期CPU时间成本 (ms/cycle)", "series": "algorithm"},
    ],
}


# ============================================================
# 基础数据结构
# ============================================================

@dataclass
class ResourceConstraint:
    affinity_cores: Optional[List[int]] = None
    cpu_quota_percent: Optional[int] = None


@dataclass
class RunRecord:
    experiment_group: str
    algorithm: str
    operation: str
    x_value: int | str
    x_label: str
    wall_time_ms: float
    cpu_total_ms: float
    peak_rss_mib: float
    bytes_processed: int = 0
    op_count: int = 0
    cycles: int = 0
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CycleRecord:
    cycle_latency_ms: float
    cycle_cpu_ms: float
    cycle_rss_mib: float
    bytes_processed: int
    sign_ops: int = 0
    verify_ops: int = 0


# ============================================================
# 通用工具
# ============================================================


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)



def human_size(n: int) -> str:
    if n < 1024:
        return f"{n}B"
    if n < 1024 * 1024:
        return f"{n // 1024}KB"
    return f"{n // (1024 * 1024)}MB"



def ns_to_ms(ns: int) -> float:
    return ns / 1_000_000



def bytes_to_mib(n: int) -> float:
    return n / (1024 * 1024)



def safe_mean(values: Sequence[float]) -> float:
    return statistics.mean(values) if values else 0.0



def percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return float(values[0])
    arr = sorted(values)
    pos = (len(arr) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(arr[lo])
    frac = pos - lo
    return float(arr[lo] * (1 - frac) + arr[hi] * frac)



def load_module_from_path(path: Path, module_name: str):
    if not path.exists():
        raise FileNotFoundError(f"模块文件不存在: {path}")
    spec = importlib.util.spec_from_file_location(module_name, str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"无法从路径加载模块: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module



def require_param(func: Callable[..., Any], param_name: str) -> None:
    sig = inspect.signature(func)
    if param_name not in sig.parameters:
        raise TypeError(f"函数 {func.__name__} 缺少参数: {param_name}")



def validate_loaded_interfaces(sym_mod, asym_mod) -> None:
    required_sym = ["aes_ctr", "chacha20", "sm4_ctr"]
    required_asym = [
        "rsa_pss_sign", "rsa_pss_verify",
        "rsa_pkcs1_sign", "rsa_pkcs1_verify",
        "ecdsa_sign", "ecdsa_verify",
        "sm2_sign_openssl", "sm2_verify_openssl",
        "sm2_sign_gmssl", "sm2_verify_gmssl",
    ]
    for name in required_sym:
        if not hasattr(sym_mod, name):
            raise AttributeError(f"对称接口模块缺少函数: {name}")
        require_param(getattr(sym_mod, name), "return_metrics")

    for name in required_asym:
        if not hasattr(asym_mod, name):
            raise AttributeError(f"非对称接口模块缺少函数: {name}")
        require_param(getattr(asym_mod, name), "return_metrics")



def export_chart_manifest(output_dir: Path) -> None:
    ensure_dir(output_dir)
    with (output_dir / "chart_manifest.json").open("w", encoding="utf-8") as f:
        json.dump(CHART_SPECS, f, ensure_ascii=False, indent=2)


# ============================================================
# 资源约束：核心绑定 + CPU配额占位符
# ============================================================


def apply_cpu_quota_placeholder(cpu_quota_percent: Optional[int]) -> None:
    """
    这里是 CPU 50% 配额限制的预留位置。
    你前面说这部分已经解决了，因此把你自己的实现填到这里即可。

    当前默认行为：仅给出提示，不实际限制 CPU 配额。
    """
    if cpu_quota_percent is not None:
        warnings.warn(
            "当前脚本未真正施加 CPU 配额限制；请将你已验证可用的 1核50% 资源限制实现填入 apply_cpu_quota_placeholder()。",
            RuntimeWarning,
        )


@contextmanager
def resource_constraint_context(constraint: Optional[ResourceConstraint]):
    old_affinity = None
    if constraint and constraint.affinity_cores and hasattr(os, "sched_getaffinity") and hasattr(os, "sched_setaffinity"):
        try:
            old_affinity = list(os.sched_getaffinity(0))
            os.sched_setaffinity(0, set(constraint.affinity_cores))
        except Exception as exc:  # noqa: BLE001
            warnings.warn(f"核心绑定失败，将继续执行: {exc}")
    if constraint:
        apply_cpu_quota_placeholder(constraint.cpu_quota_percent)
    try:
        yield
    finally:
        if old_affinity is not None:
            try:
                os.sched_setaffinity(0, set(old_affinity))
            except Exception:
                pass


# ============================================================
# 统一上下文：加载算法接口与密钥材料
# ============================================================


@dataclass
class FrameworkContext:
    sym_mod: Any
    asym_mod: Any
    rsa_priv: Path
    rsa_pub: Path
    ecdsa_priv: Path
    ecdsa_pub: Path
    sm2_priv_pem: Path
    sm2_pub_pem: Path
    sm2_priv_hex: str
    sm2_pub_hex: str



def build_context() -> FrameworkContext:
    sym_mod = load_module_from_path(SYMMETRIC_MODULE_PATH, "sym_mod_framework")
    asym_mod = load_module_from_path(ASYMMETRIC_MODULE_PATH, "asym_mod_framework")
    validate_loaded_interfaces(sym_mod, asym_mod)

    rsa_priv = KEY_DIR / "rsa_3072_priv.pem"
    rsa_pub = KEY_DIR / "rsa_3072_pub.pem"
    ecdsa_priv = KEY_DIR / "ecdsa_p256_priv.pem"
    ecdsa_pub = KEY_DIR / "ecdsa_p256_pub.pem"
    sm2_priv_pem = KEY_DIR / "sm2_priv.pem"
    sm2_pub_pem = KEY_DIR / "sm2_pub.pem"
    sm2_priv_hex_path = KEY_DIR / "sm2_private.hex"
    sm2_pub_hex_path = KEY_DIR / "sm2_public.hex"

    for p in [rsa_priv, rsa_pub, ecdsa_priv, ecdsa_pub, sm2_priv_pem, sm2_pub_pem, sm2_priv_hex_path, sm2_pub_hex_path]:
        if not p.exists():
            raise FileNotFoundError(f"密钥文件不存在: {p}")

    sm2_priv_hex = sm2_priv_hex_path.read_text(encoding="utf-8").strip()
    sm2_pub_hex = sm2_pub_hex_path.read_text(encoding="utf-8").strip()

    return FrameworkContext(
        sym_mod=sym_mod,
        asym_mod=asym_mod,
        rsa_priv=rsa_priv,
        rsa_pub=rsa_pub,
        ecdsa_priv=ecdsa_priv,
        ecdsa_pub=ecdsa_pub,
        sm2_priv_pem=sm2_priv_pem,
        sm2_pub_pem=sm2_pub_pem,
        sm2_priv_hex=sm2_priv_hex,
        sm2_pub_hex=sm2_pub_hex,
    )


# ============================================================
# 对称算法调用封装
# ============================================================


SYMMETRIC_ALGORITHMS = ["aes128_on", "aes256_on", "chacha20", "sm4"]
ASYMMETRIC_OPENSSL_ALGORITHMS = ["rsa_pss", "rsa_pkcs1", "ecdsa_p256", "sm2_openssl"]
ASYMMETRIC_MICRO_ALGORITHMS = ["rsa_pss", "rsa_pkcs1", "ecdsa_p256", "sm2_gmssl", "sm2_openssl"]


def call_symmetric_once(ctx: FrameworkContext, algorithm: str, operation: str, data: bytes):
    decrypt = operation == "decrypt"
    if algorithm == "aes128_on":
        key = os.urandom(16)
        iv = os.urandom(16)
        return ctx.sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=128, decrypt=decrypt, hw_accel=True, return_metrics=True)
    if algorithm == "aes256_on":
        key = os.urandom(32)
        iv = os.urandom(16)
        return ctx.sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=256, decrypt=decrypt, hw_accel=True, return_metrics=True)
    if algorithm == "chacha20":
        key = os.urandom(32)
        iv = os.urandom(16)
        return ctx.sym_mod.chacha20(key=key, iv=iv, data=data, decrypt=decrypt, return_metrics=True)
    if algorithm == "sm4":
        key = os.urandom(16)
        iv = os.urandom(16)
        return ctx.sym_mod.sm4_ctr(key=key, iv=iv, data=data, decrypt=decrypt, return_metrics=True)
    raise ValueError(f"未知对称算法: {algorithm}")



def build_symmetric_material(algorithm: str):
    if algorithm == "aes128_on":
        return os.urandom(16), os.urandom(16)
    if algorithm == "aes256_on":
        return os.urandom(32), os.urandom(16)
    if algorithm == "chacha20":
        return os.urandom(32), os.urandom(16)
    if algorithm == "sm4":
        return os.urandom(16), os.urandom(16)
    raise ValueError(f"未知对称算法: {algorithm}")



def symmetric_encrypt(ctx: FrameworkContext, algorithm: str, key: bytes, iv: bytes, data: bytes):
    if algorithm == "aes128_on":
        return ctx.sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=128, decrypt=False, hw_accel=True, return_metrics=True)
    if algorithm == "aes256_on":
        return ctx.sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=256, decrypt=False, hw_accel=True, return_metrics=True)
    if algorithm == "chacha20":
        return ctx.sym_mod.chacha20(key=key, iv=iv, data=data, decrypt=False, return_metrics=True)
    if algorithm == "sm4":
        return ctx.sym_mod.sm4_ctr(key=key, iv=iv, data=data, decrypt=False, return_metrics=True)
    raise ValueError(f"未知对称算法: {algorithm}")



def symmetric_decrypt(ctx: FrameworkContext, algorithm: str, key: bytes, iv: bytes, data: bytes):
    if algorithm == "aes128_on":
        return ctx.sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=128, decrypt=True, hw_accel=True, return_metrics=True)
    if algorithm == "aes256_on":
        return ctx.sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=256, decrypt=True, hw_accel=True, return_metrics=True)
    if algorithm == "chacha20":
        return ctx.sym_mod.chacha20(key=key, iv=iv, data=data, decrypt=True, return_metrics=True)
    if algorithm == "sm4":
        return ctx.sym_mod.sm4_ctr(key=key, iv=iv, data=data, decrypt=True, return_metrics=True)
    raise ValueError(f"未知对称算法: {algorithm}")


# ============================================================
# 非对称算法调用封装
# ============================================================


def asymmetric_sign(ctx: FrameworkContext, algorithm: str, digest: bytes):
    if algorithm == "rsa_pss":
        return ctx.asym_mod.rsa_pss_sign(private_key_path=ctx.rsa_priv, data=digest, return_metrics=True)
    if algorithm == "rsa_pkcs1":
        return ctx.asym_mod.rsa_pkcs1_sign(private_key_path=ctx.rsa_priv, data=digest, return_metrics=True)
    if algorithm == "ecdsa_p256":
        return ctx.asym_mod.ecdsa_sign(private_key_path=ctx.ecdsa_priv, data=digest, return_metrics=True)
    if algorithm == "sm2_openssl":
        return ctx.asym_mod.sm2_sign_openssl(private_key_path=ctx.sm2_priv_pem, data=digest, return_metrics=True)
    if algorithm == "sm2_gmssl":
        return ctx.asym_mod.sm2_sign_gmssl(private_key_hex=ctx.sm2_priv_hex, public_key_hex=ctx.sm2_pub_hex, data=digest, return_metrics=True)
    raise ValueError(f"未知非对称算法: {algorithm}")



def asymmetric_verify(ctx: FrameworkContext, algorithm: str, digest: bytes, signature: bytes):
    if algorithm == "rsa_pss":
        return ctx.asym_mod.rsa_pss_verify(public_key_path=ctx.rsa_pub, data=digest, signature=signature, return_metrics=True)
    if algorithm == "rsa_pkcs1":
        return ctx.asym_mod.rsa_pkcs1_verify(public_key_path=ctx.rsa_pub, data=digest, signature=signature, return_metrics=True)
    if algorithm == "ecdsa_p256":
        return ctx.asym_mod.ecdsa_verify(public_key_path=ctx.ecdsa_pub, data=digest, signature=signature, return_metrics=True)
    if algorithm == "sm2_openssl":
        return ctx.asym_mod.sm2_verify_openssl(public_key_path=ctx.sm2_pub_pem, data=digest, signature=signature, return_metrics=True)
    if algorithm == "sm2_gmssl":
        return ctx.asym_mod.sm2_verify_gmssl(public_key_hex=ctx.sm2_pub_hex, data=digest, signature=signature, return_metrics=True)
    raise ValueError(f"未知非对称算法: {algorithm}")


# ============================================================
# 测试任务生成模块（4.5.1）
# ============================================================


def generate_micro_symmetric_tasks() -> List[Dict[str, Any]]:
    tasks = []
    for alg in SYMMETRIC_ALGORITHMS:
        for msg_len in MICRO_SYM_LENGTHS:
            tasks.append({
                "experiment_group": "micro_symmetric",
                "algorithm": alg,
                "msg_len": msg_len,
                "operations": ["encrypt", "decrypt"],
                "runtime_seconds": MICRO_SYM_RUNTIME_SECONDS,
                "warmup": MICRO_WARMUP,
            })
    return tasks



def generate_micro_asymmetric_tasks() -> List[Dict[str, Any]]:
    tasks = []
    for alg in ASYMMETRIC_MICRO_ALGORITHMS:
        lengths = [32] if alg == "sm2_openssl" else MICRO_ASYM_DIGEST_LENGTHS
        for digest_len in lengths:
            tasks.append({
                "experiment_group": "micro_asymmetric",
                "algorithm": alg,
                "digest_len": digest_len,
                "operations": ["sign", "verify"],
                "repeat": MICRO_ASYM_REPEAT,
                "warmup": MICRO_WARMUP,
            })
    return tasks



def generate_iot_tasks() -> List[Dict[str, Any]]:
    tasks = []
    for alg in SYMMETRIC_ALGORITHMS:
        for msg_len in IOT_LENGTHS:
            tasks.append({
                "experiment_group": "scenario_iot",
                "algorithm": alg,
                "msg_len": msg_len,
                "cycles": IOT_CYCLES,
                "operation_ratio": (1, 1),
                "resource_constraint": ResourceConstraint(affinity_cores=IOT_CPU_AFFINITY_CORES, cpu_quota_percent=IOT_CPU_QUOTA_PERCENT),
            })
    return tasks



def generate_cloud_tasks() -> List[Dict[str, Any]]:
    tasks = []
    for alg in SYMMETRIC_ALGORITHMS:
        for msg_len in CLOUD_LENGTHS:
            tasks.append({
                "experiment_group": "scenario_cloud",
                "algorithm": alg,
                "msg_len": msg_len,
                "total_input_bytes": CLOUD_TOTAL_INPUT_BYTES,
                "operation_ratio": (1, 1),
                "resource_constraint": None,
            })
    return tasks



def generate_cloud_concurrency_tasks() -> List[Dict[str, Any]]:
    tasks = []
    for alg in SYMMETRIC_ALGORITHMS:
        tasks.append({
            "experiment_group": "scenario_cloud_concurrency",
            "algorithm": alg,
            "msg_len": CLOUD_CONCURRENCY_LENGTH,
            "total_input_bytes": CLOUD_CONCURRENCY_TOTAL_INPUT_BYTES,
            "workers": CLOUD_CONCURRENCY_WORKERS,
        })
    return tasks



def generate_blockchain_tasks() -> List[Dict[str, Any]]:
    tasks = []
    cycles = BLOCKCHAIN_TOTAL_OPS // 10
    for alg in ASYMMETRIC_OPENSSL_ALGORITHMS:
        tasks.append({
            "experiment_group": "scenario_blockchain",
            "algorithm": alg,
            "digest_len": BLOCKCHAIN_DIGEST_LEN,
            "cycles": cycles,
            "operation_ratio": (1, 9),
            "resource_constraint": None,
        })
    return tasks


# ============================================================
# 算法接口调用与执行控制模块（4.5.2）
# ============================================================


def warmup_symmetric(ctx: FrameworkContext, algorithm: str, msg_len: int, rounds: int) -> None:
    key, iv = build_symmetric_material(algorithm)
    plaintext = os.urandom(msg_len)
    for _ in range(rounds):
        ciphertext, _ = symmetric_encrypt(ctx, algorithm, key, iv, plaintext)
        recovered, _ = symmetric_decrypt(ctx, algorithm, key, iv, ciphertext)
        if recovered != plaintext:
            raise RuntimeError(f"{algorithm} 正确性校验失败")



def warmup_asymmetric(ctx: FrameworkContext, algorithm: str, digest_len: int, rounds: int) -> None:
    digest = os.urandom(digest_len)
    for _ in range(rounds):
        sig, _ = asymmetric_sign(ctx, algorithm, digest)
        ok, _ = asymmetric_verify(ctx, algorithm, digest, sig)
        if ok is not True:
            raise RuntimeError(f"{algorithm} 正确性校验失败")


# ============================================================
# 计时与资源监测模块（4.5.3）
# 本框架默认依赖各底层接口已返回 wall_time/cpu_time/rss 三项原始测量。
# ============================================================


def metric_triplet_to_record(experiment_group: str, algorithm: str, operation: str, x_value: int | str, x_label: str, metrics, *, bytes_processed: int = 0, op_count: int = 0, cycles: int = 0, extra: Optional[Dict[str, Any]] = None) -> RunRecord:
    return RunRecord(
        experiment_group=experiment_group,
        algorithm=algorithm,
        operation=operation,
        x_value=x_value,
        x_label=x_label,
        wall_time_ms=ns_to_ms(metrics.wall_time_ns),
        cpu_total_ms=ns_to_ms(metrics.cpu_total_time_ns),
        peak_rss_mib=bytes_to_mib(metrics.peak_rss_bytes),
        bytes_processed=bytes_processed,
        op_count=op_count,
        cycles=cycles,
        extra=extra or {},
    )


# ============================================================
# 结果汇总与统计处理模块（4.5.4）
# ============================================================


def aggregate_micro_symmetric(records: List[RunRecord]) -> List[Dict[str, Any]]:
    grouped: Dict[tuple, List[RunRecord]] = {}
    for r in records:
        grouped.setdefault((r.algorithm, r.operation, r.x_value, r.x_label), []).append(r)

    rows = []
    for (alg, op, x_value, x_label), items in grouped.items():
        wall = [r.wall_time_ms for r in items]
        cpu = [r.cpu_total_ms for r in items]
        rss = [r.peak_rss_mib for r in items]
        total_bytes = sum(r.bytes_processed for r in items)
        total_wall_s = sum(r.wall_time_ms for r in items) / 1000.0
        total_cpu_ms = sum(r.cpu_total_ms for r in items)
        total_mb = bytes_to_mib(total_bytes)

        rows.append({
            "experiment_group": "micro_symmetric",
            "algorithm": alg,
            "operation": op,
            "x_value": x_value,
            "x_label": x_label,
            "throughput_mb_s": (total_mb / total_wall_s) if total_wall_s > 0 else 0.0,
            "mean_wall_ms": safe_mean(wall),
            "p95_wall_ms": percentile(wall, 0.95),
            "cpu_time_cost_ms_per_mb": (total_cpu_ms / total_mb) if total_mb > 0 else 0.0,
            "mean_peak_rss_mib": safe_mean(rss),
            "sample_count": len(items),
        })
    return sorted(rows, key=lambda x: (x["operation"], x["algorithm"], x["x_value"]))



def aggregate_micro_asymmetric(records: List[RunRecord]) -> List[Dict[str, Any]]:
    grouped: Dict[tuple, List[RunRecord]] = {}
    for r in records:
        grouped.setdefault((r.algorithm, r.operation, r.x_value, r.x_label), []).append(r)

    rows = []
    for (alg, op, x_value, x_label), items in grouped.items():
        wall = [r.wall_time_ms for r in items]
        cpu = [r.cpu_total_ms for r in items]
        rss = [r.peak_rss_mib for r in items]
        total_ops = sum(r.op_count for r in items)
        total_wall_s = sum(r.wall_time_ms for r in items) / 1000.0
        total_cpu_ms = sum(r.cpu_total_ms for r in items)
        rows.append({
            "experiment_group": "micro_asymmetric",
            "algorithm": alg,
            "operation": op,
            "x_value": x_value,
            "x_label": x_label,
            "throughput_ops_s": (total_ops / total_wall_s) if total_wall_s > 0 else 0.0,
            "mean_wall_ms": safe_mean(wall),
            "cpu_time_cost_ms_per_op": (total_cpu_ms / total_ops) if total_ops > 0 else 0.0,
            "mean_peak_rss_mib": safe_mean(rss),
            "sample_count": len(items),
        })
    return sorted(rows, key=lambda x: (x["operation"], x["algorithm"], x["x_value"]))



def aggregate_iot(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(rows, key=lambda x: (x["algorithm"], x["x_value"]))



def aggregate_cloud(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(rows, key=lambda x: (x["algorithm"], x["x_value"]))



def aggregate_blockchain(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(rows, key=lambda x: x["algorithm"])


# ============================================================
# 图表生成与结果输出模块（4.5.5）
# ============================================================


def save_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    ensure_dir(path.parent)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)



def save_raw_csv(records: List[RunRecord], path: Path) -> None:
    ensure_dir(path.parent)
    if not records:
        return
    rows = [asdict(r) for r in records]
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)



def grouped_bar_plot(rows: List[Dict[str, Any]], metric: str, title: str, xlabel: str, ylabel: str, output_path: Path, *, split: Optional[str] = None) -> None:
    ensure_dir(output_path.parent)

    if split:
        split_values = sorted({r[split] for r in rows})
        for split_val in split_values:
            subset = [r for r in rows if r[split] == split_val]
            grouped_bar_plot(subset, metric, f"{title}-{split_val}", xlabel, ylabel, output_path.with_name(f"{output_path.stem}_{split_val}{output_path.suffix}"))
        return

    x_labels = sorted({r["x_label"] for r in rows}, key=lambda x: _sort_key_from_label(x))
    algorithms = sorted({r["algorithm"] for r in rows})
    x_index = list(range(len(x_labels)))
    bar_width = 0.8 / max(1, len(algorithms))

    fig, ax = plt.subplots(figsize=(10, 6))
    for idx, alg in enumerate(algorithms):
        values = []
        for x_label in x_labels:
            matched = [r for r in rows if r["algorithm"] == alg and r["x_label"] == x_label]
            values.append(matched[0][metric] if matched else 0.0)
        offset = [x + idx * bar_width for x in x_index]
        ax.bar(offset, values, width=bar_width, label=alg)

    center_positions = [x + bar_width * (len(algorithms) - 1) / 2 for x in x_index]
    ax.set_xticks(center_positions)
    ax.set_xticklabels(x_labels)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend()
    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)



def line_plot(rows: List[Dict[str, Any]], metric: str, title: str, xlabel: str, ylabel: str, output_path: Path, *, split: Optional[str] = None) -> None:
    ensure_dir(output_path.parent)

    if split:
        split_values = sorted({r[split] for r in rows})
        for split_val in split_values:
            subset = [r for r in rows if r[split] == split_val]
            line_plot(subset, metric, f"{title}-{split_val}", xlabel, ylabel, output_path.with_name(f"{output_path.stem}_{split_val}{output_path.suffix}"))
        return

    fig, ax = plt.subplots(figsize=(10, 6))
    algorithms = sorted({r["algorithm"] for r in rows})
    for alg in algorithms:
        subset = sorted([r for r in rows if r["algorithm"] == alg], key=lambda x: _sort_key_from_label(x["x_label"]))
        ax.plot([r["x_label"] for r in subset], [r[metric] for r in subset], marker="o", label=alg)

    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend()
    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)



def _sort_key_from_label(label: str):
    if label.endswith("B") and "KB" not in label and "MB" not in label:
        return int(label[:-1])
    if label.endswith("KB"):
        return int(label[:-2]) * 1024
    if label.endswith("MB"):
        return int(label[:-2]) * 1024 * 1024
    try:
        return int(label)
    except Exception:
        return label



def plot_by_specs(rows: List[Dict[str, Any]], output_dir: Path, spec_key: str) -> None:
    specs = CHART_SPECS[spec_key]
    ensure_dir(output_dir)
    for spec in specs:
        metric = spec["metric"]
        chart = spec["chart"]
        xlabel = spec["xlabel"]
        ylabel = spec["ylabel"]
        title = f"{spec_key}_{metric}"
        output_path = output_dir / f"{spec_key}_{metric}.png"
        split = spec.get("split")
        if chart == "line":
            line_plot(rows, metric, title, xlabel, ylabel, output_path, split=split)
        elif chart == "grouped_bar":
            grouped_bar_plot(rows, metric, title, xlabel, ylabel, output_path, split=split)
        else:
            raise ValueError(f"未知图表类型: {chart}")


# ============================================================
# 微基准执行
# ============================================================


def run_micro_symmetric_suite(ctx: FrameworkContext, output_dir: Path) -> None:
    raw_records: List[RunRecord] = []
    tasks = generate_micro_symmetric_tasks()
    print("========== 开始执行微基准：对称算法 ==========")

    for task in tasks:
        alg = task["algorithm"]
        msg_len = task["msg_len"]
        print(f"[micro_sym] {alg} @ {human_size(msg_len)}")

        warmup_symmetric(ctx, alg, msg_len, task["warmup"])
        key, iv = build_symmetric_material(alg)
        plaintext = os.urandom(msg_len)
        ciphertext, _ = symmetric_encrypt(ctx, alg, key, iv, plaintext)

        # encrypt
        start = time.perf_counter()
        while time.perf_counter() - start < task["runtime_seconds"]:
            _, m = symmetric_encrypt(ctx, alg, key, iv, plaintext)
            raw_records.append(metric_triplet_to_record("micro_symmetric", alg, "encrypt", msg_len, human_size(msg_len), m, bytes_processed=msg_len, op_count=1))

        # decrypt
        start = time.perf_counter()
        while time.perf_counter() - start < task["runtime_seconds"]:
            recovered, m = symmetric_decrypt(ctx, alg, key, iv, ciphertext)
            if recovered != plaintext:
                raise RuntimeError(f"{alg} 解密结果错误")
            raw_records.append(metric_triplet_to_record("micro_symmetric", alg, "decrypt", msg_len, human_size(msg_len), m, bytes_processed=msg_len, op_count=1))

    agg_rows = aggregate_micro_symmetric(raw_records)
    save_raw_csv(raw_records, output_dir / "micro_symmetric_raw.csv")
    save_csv(agg_rows, output_dir / "micro_symmetric_agg.csv")
    plot_by_specs(agg_rows, output_dir / "figures", "micro_symmetric")



def run_micro_asymmetric_suite(ctx: FrameworkContext, output_dir: Path) -> None:
    raw_records: List[RunRecord] = []
    tasks = generate_micro_asymmetric_tasks()
    print("========== 开始执行微基准：非对称与签名/验签 ==========")

    for task in tasks:
        alg = task["algorithm"]
        digest_len = task["digest_len"]
        print(f"[micro_asym] {alg} @ {digest_len}B")

        warmup_asymmetric(ctx, alg, digest_len, task["warmup"])
        digest = os.urandom(digest_len)
        signature, _ = asymmetric_sign(ctx, alg, digest)

        for _ in range(task["repeat"]):
            _, m = asymmetric_sign(ctx, alg, digest)
            raw_records.append(metric_triplet_to_record("micro_asymmetric", alg, "sign", digest_len, f"{digest_len}B", m, op_count=1))

        for _ in range(task["repeat"]):
            ok, m = asymmetric_verify(ctx, alg, digest, signature)
            if ok is not True:
                raise RuntimeError(f"{alg} 验签失败")
            raw_records.append(metric_triplet_to_record("micro_asymmetric", alg, "verify", digest_len, f"{digest_len}B", m, op_count=1))

    agg_rows = aggregate_micro_asymmetric(raw_records)
    save_raw_csv(raw_records, output_dir / "micro_asymmetric_raw.csv")
    save_csv(agg_rows, output_dir / "micro_asymmetric_agg.csv")
    plot_by_specs(agg_rows, output_dir / "figures", "micro_asymmetric")


# ============================================================
# 场景化实验执行
# ============================================================


def run_iot_suite(ctx: FrameworkContext, output_dir: Path) -> None:
    tasks = generate_iot_tasks()
    rows: List[Dict[str, Any]] = []
    print("========== 开始执行场景化实验：IoT/边缘 ==========")

    for task in tasks:
        alg = task["algorithm"]
        msg_len = task["msg_len"]
        cycles = task["cycles"]
        constraint = task["resource_constraint"]
        key, iv = build_symmetric_material(alg)
        plaintext = os.urandom(msg_len)
        cycle_records: List[CycleRecord] = []

        with resource_constraint_context(constraint):
            warmup_symmetric(ctx, alg, msg_len, MICRO_WARMUP)
            for _ in range(cycles):
                ciphertext, m1 = symmetric_encrypt(ctx, alg, key, iv, plaintext)
                recovered, m2 = symmetric_decrypt(ctx, alg, key, iv, ciphertext)
                if recovered != plaintext:
                    raise RuntimeError(f"{alg} IoT 场景正确性失败")
                cycle_records.append(CycleRecord(
                    cycle_latency_ms=ns_to_ms(m1.wall_time_ns) + ns_to_ms(m2.wall_time_ns),
                    cycle_cpu_ms=ns_to_ms(m1.cpu_total_time_ns) + ns_to_ms(m2.cpu_total_time_ns),
                    cycle_rss_mib=max(bytes_to_mib(m1.peak_rss_bytes), bytes_to_mib(m2.peak_rss_bytes)),
                    bytes_processed=msg_len * 2,
                ))

        cycle_latencies = [c.cycle_latency_ms for c in cycle_records]
        total_cpu_ms = sum(c.cycle_cpu_ms for c in cycle_records)
        total_mib = bytes_to_mib(sum(c.bytes_processed for c in cycle_records))
        rows.append({
            "experiment_group": "scenario_iot",
            "algorithm": alg,
            "x_value": msg_len,
            "x_label": human_size(msg_len),
            "mean_cycle_latency_ms": safe_mean(cycle_latencies),
            "p95_cycle_latency_ms": percentile(cycle_latencies, 0.95),
            "cpu_time_cost_ms_per_mb": (total_cpu_ms / total_mib) if total_mib > 0 else 0.0,
            "mean_cycle_rss_mib": safe_mean([c.cycle_rss_mib for c in cycle_records]),
            "cycles": cycles,
        })

    agg_rows = aggregate_iot(rows)
    save_csv(agg_rows, output_dir / "scenario_iot_agg.csv")
    plot_by_specs(agg_rows, output_dir / "figures", "scenario_iot")



def run_cloud_suite(ctx: FrameworkContext, output_dir: Path) -> None:
    tasks = generate_cloud_tasks()
    rows: List[Dict[str, Any]] = []
    print("========== 开始执行场景化实验：云计算/数据中心 ==========")

    for task in tasks:
        alg = task["algorithm"]
        msg_len = task["msg_len"]
        total_input_bytes = task["total_input_bytes"]
        rounds = math.ceil(total_input_bytes / msg_len)
        key, iv = build_symmetric_material(alg)
        plaintext = os.urandom(msg_len)
        wall_sum_ms = 0.0
        cpu_sum_ms = 0.0
        bytes_processed = 0

        warmup_symmetric(ctx, alg, msg_len, MICRO_WARMUP)
        for _ in range(rounds):
            ciphertext, m1 = symmetric_encrypt(ctx, alg, key, iv, plaintext)
            recovered, m2 = symmetric_decrypt(ctx, alg, key, iv, ciphertext)
            if recovered != plaintext:
                raise RuntimeError(f"{alg} 云场景正确性失败")
            wall_sum_ms += ns_to_ms(m1.wall_time_ns) + ns_to_ms(m2.wall_time_ns)
            cpu_sum_ms += ns_to_ms(m1.cpu_total_time_ns) + ns_to_ms(m2.cpu_total_time_ns)
            bytes_processed += msg_len * 2

        total_wall_s = wall_sum_ms / 1000.0
        total_mib = bytes_to_mib(bytes_processed)
        rows.append({
            "experiment_group": "scenario_cloud",
            "algorithm": alg,
            "x_value": msg_len,
            "x_label": human_size(msg_len),
            "throughput_mb_s": (total_mib / total_wall_s) if total_wall_s > 0 else 0.0,
            "cpu_time_cost_ms_per_mb": (cpu_sum_ms / total_mib) if total_mib > 0 else 0.0,
            "bytes_processed": bytes_processed,
        })

    agg_rows = aggregate_cloud(rows)
    save_csv(agg_rows, output_dir / "scenario_cloud_agg.csv")
    plot_by_specs(agg_rows, output_dir / "figures", "scenario_cloud")


# ---- 云场景并发扩展性：多进程并发 ----

def _load_sym_module_in_worker(path_str: str):
    path = Path(path_str)
    return load_module_from_path(path, f"worker_sym_{os.getpid()}")



def _concurrency_worker(algorithm: str, msg_len: int, task_bytes: int, sym_module_path: str) -> int:
    sym_mod = _load_sym_module_in_worker(sym_module_path)

    def build_material(alg: str):
        if alg == "aes128_on":
            return os.urandom(16), os.urandom(16)
        if alg == "aes256_on":
            return os.urandom(32), os.urandom(16)
        if alg == "chacha20":
            return os.urandom(32), os.urandom(16)
        if alg == "sm4":
            return os.urandom(16), os.urandom(16)
        raise ValueError(alg)

    key, iv = build_material(algorithm)
    plaintext = os.urandom(msg_len)

    def enc_once(data: bytes):
        if algorithm == "aes128_on":
            return sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=128, decrypt=False, hw_accel=True, return_metrics=False)
        if algorithm == "aes256_on":
            return sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=256, decrypt=False, hw_accel=True, return_metrics=False)
        if algorithm == "chacha20":
            return sym_mod.chacha20(key=key, iv=iv, data=data, decrypt=False, return_metrics=False)
        if algorithm == "sm4":
            return sym_mod.sm4_ctr(key=key, iv=iv, data=data, decrypt=False, return_metrics=False)
        raise ValueError(algorithm)

    def dec_once(data: bytes):
        if algorithm == "aes128_on":
            return sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=128, decrypt=True, hw_accel=True, return_metrics=False)
        if algorithm == "aes256_on":
            return sym_mod.aes_ctr(key=key, iv=iv, data=data, key_bits=256, decrypt=True, hw_accel=True, return_metrics=False)
        if algorithm == "chacha20":
            return sym_mod.chacha20(key=key, iv=iv, data=data, decrypt=True, return_metrics=False)
        if algorithm == "sm4":
            return sym_mod.sm4_ctr(key=key, iv=iv, data=data, decrypt=True, return_metrics=False)
        raise ValueError(algorithm)

    # 预热
    for _ in range(3):
        c = enc_once(plaintext)
        _ = dec_once(c)

    rounds = math.ceil(task_bytes / msg_len)
    processed = 0
    for _ in range(rounds):
        c = enc_once(plaintext)
        _ = dec_once(c)
        processed += msg_len * 2
    return processed



def run_cloud_concurrency_suite(output_dir: Path) -> None:
    from concurrent.futures import ProcessPoolExecutor

    tasks = generate_cloud_concurrency_tasks()
    rows: List[Dict[str, Any]] = []
    print("========== 开始执行场景化实验：云场景并发扩展性 ==========")

    for task in tasks:
        alg = task["algorithm"]
        msg_len = task["msg_len"]
        total_input_bytes = task["total_input_bytes"]
        workers_list = task["workers"]
        baseline = None

        for workers in workers_list:
            bytes_per_worker = total_input_bytes // workers
            t0 = time.perf_counter()
            with ProcessPoolExecutor(max_workers=workers) as executor:
                futures = [
                    executor.submit(_concurrency_worker, alg, msg_len, bytes_per_worker, str(SYMMETRIC_MODULE_PATH))
                    for _ in range(workers)
                ]
                processed = sum(f.result() for f in futures)
            t1 = time.perf_counter()
            elapsed = t1 - t0
            throughput = bytes_to_mib(processed) / elapsed if elapsed > 0 else 0.0
            if baseline is None:
                baseline = throughput
            rows.append({
                "experiment_group": "scenario_cloud_concurrency",
                "algorithm": alg,
                "x_value": workers,
                "x_label": str(workers),
                "throughput_mb_s": throughput,
                "relative_speedup": (throughput / baseline) if baseline else 0.0,
                "elapsed_s": elapsed,
                "bytes_processed": processed,
            })
            print(f"[cloud_concurrency] {alg} workers={workers} throughput={throughput:.3f} MiB/s speedup={(throughput / baseline) if baseline else 0.0:.3f}")

    save_csv(rows, output_dir / "scenario_cloud_concurrency_agg.csv")
    plot_by_specs(rows, output_dir / "figures", "scenario_cloud_concurrency")



def run_blockchain_suite(ctx: FrameworkContext, output_dir: Path) -> None:
    tasks = generate_blockchain_tasks()
    rows: List[Dict[str, Any]] = []
    print("========== 开始执行场景化实验：区块链/分布式验证 ==========")

    for task in tasks:
        alg = task["algorithm"]
        digest_len = task["digest_len"]
        cycles = task["cycles"]
        digest = os.urandom(digest_len)
        warmup_asymmetric(ctx, alg, digest_len, MICRO_WARMUP)

        cycle_records: List[CycleRecord] = []
        for _ in range(cycles):
            sig, m_sign = asymmetric_sign(ctx, alg, digest)
            cycle_wall = ns_to_ms(m_sign.wall_time_ns)
            cycle_cpu = ns_to_ms(m_sign.cpu_total_time_ns)
            cycle_rss = bytes_to_mib(m_sign.peak_rss_bytes)
            for _ in range(9):
                ok, m_verify = asymmetric_verify(ctx, alg, digest, sig)
                if ok is not True:
                    raise RuntimeError(f"{alg} 区块链场景验签失败")
                cycle_wall += ns_to_ms(m_verify.wall_time_ns)
                cycle_cpu += ns_to_ms(m_verify.cpu_total_time_ns)
                cycle_rss = max(cycle_rss, bytes_to_mib(m_verify.peak_rss_bytes))
            cycle_records.append(CycleRecord(
                cycle_latency_ms=cycle_wall,
                cycle_cpu_ms=cycle_cpu,
                cycle_rss_mib=cycle_rss,
                bytes_processed=0,
                sign_ops=1,
                verify_ops=9,
            ))

        total_wall_s = sum(c.cycle_latency_ms for c in cycle_records) / 1000.0
        total_cpu_ms = sum(c.cycle_cpu_ms for c in cycle_records)
        rows.append({
            "experiment_group": "scenario_blockchain",
            "algorithm": alg,
            "x_value": alg,
            "x_label": alg,
            "mean_cycle_latency_ms": safe_mean([c.cycle_latency_ms for c in cycle_records]),
            "cycle_throughput_s": (cycles / total_wall_s) if total_wall_s > 0 else 0.0,
            "cpu_time_cost_ms_per_cycle": (total_cpu_ms / cycles) if cycles > 0 else 0.0,
            "mean_cycle_rss_mib": safe_mean([c.cycle_rss_mib for c in cycle_records]),
            "cycles": cycles,
        })

    agg_rows = aggregate_blockchain(rows)
    save_csv(agg_rows, output_dir / "scenario_blockchain_agg.csv")
    plot_by_specs(agg_rows, output_dir / "figures", "scenario_blockchain")


# ============================================================
# 主入口
# ============================================================


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="典型加密算法自动化测试框架")
    parser.add_argument(
        "--mode",
        choices=[
            "micro_symmetric",
            "micro_asymmetric",
            "scenario_iot",
            "scenario_cloud",
            "scenario_blockchain",
            "all",
        ],
        default=None,
        help="选择要执行的实验模块；若不提供，则进入交互式菜单",
    )
    parser.add_argument("--output-dir", type=str, default=str(OUTPUT_DIR), help="结果输出目录")
    return parser.parse_args()


def _prompt_choice(title: str, options: List[tuple[str, str]]) -> str:
    print(f"{title}")
    for idx, (_, label) in enumerate(options, start=1):
        print(f"  {idx}. {label}")
    while True:
        raw = input("请输入序号: ").strip()
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(options):
                return options[idx - 1][0]
        print("输入无效，请重新输入。")


def choose_mode_interactively() -> str:
    level1 = _prompt_choice(
        "请选择实验类型",
        [("micro", "微基准测试"), ("scenario", "场景化实验"), ("all", "全部运行")],
    )
    if level1 == "all":
        return "all"
    if level1 == "micro":
        return _prompt_choice(
            "请选择微基准测试类型",
            [("micro_symmetric", "对称算法微基准"), ("micro_asymmetric", "非对称/签名验签微基准")],
        )
    return _prompt_choice(
        "请选择场景化实验类型",
        [("scenario_iot", "IoT/边缘资源受限场景"), ("scenario_cloud", "云计算/数据中心场景"), ("scenario_blockchain", "区块链/分布式验证场景")],
    )


def main() -> None:
    args = parse_args()
    mode = args.mode or choose_mode_interactively()
    output_dir = Path(args.output_dir)
    ensure_dir(output_dir)
    export_chart_manifest(output_dir)

    ctx = None
    if mode in {"micro_symmetric", "micro_asymmetric", "scenario_iot", "scenario_cloud", "scenario_blockchain", "all"}:
        ctx = build_context()

    if mode in {"micro_symmetric", "all"}:
        run_micro_symmetric_suite(ctx, output_dir / "micro_symmetric")
    if mode in {"micro_asymmetric", "all"}:
        run_micro_asymmetric_suite(ctx, output_dir / "micro_asymmetric")
    if mode in {"scenario_iot", "all"}:
        run_iot_suite(ctx, output_dir / "scenario_iot")
    if mode in {"scenario_cloud", "all"}:
        run_cloud_suite(ctx, output_dir / "scenario_cloud")
        run_cloud_concurrency_suite(output_dir / "scenario_cloud_concurrency")
    if mode in {"scenario_blockchain", "all"}:
        run_blockchain_suite(ctx, output_dir / "scenario_blockchain")

    print(f"全部完成。结果输出目录: {output_dir.resolve()}")


if __name__ == "__main__":
    main()
