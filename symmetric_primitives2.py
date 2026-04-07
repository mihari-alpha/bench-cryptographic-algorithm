import os
import tempfile
import time
import resource
from dataclasses import dataclass
import subprocess
from pathlib import Path
from typing import Optional, Union
import psutil

@dataclass
class ProcMetrics:
    wall_time_ns: int
    cpu_user_time_ns: int
    cpu_sys_time_ns: int
    cpu_total_time_ns: int
    peak_rss_bytes: int
    sample_count: int

def _decode_maybe(value) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return value.decode(errors="ignore")


def _children_cpu_snapshot() -> tuple[float, float]:
    """
    返回当前进程已回收子进程的 user/system CPU 时间快照（单位：秒）。
    适用于 Linux / Ubuntu。
    """
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime, usage.ru_stime


def _sample_process_rss(proc_obj: Optional[psutil.Process]) -> int:
    """
    采样单个进程 RSS。若进程已结束或不可访问，返回 0。
    """
    if proc_obj is None:
        return 0
    try:
        with proc_obj.oneshot():
            return proc_obj.memory_info().rss
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return 0
    
def _build_openssl_env(hw_accel: bool = True) -> dict:
    """
    构建 OpenSSL 调用环境变量。

    hw_accel=True:
        删除 OPENSSL_ia32cap，恢复 OpenSSL 默认自动探测 CPU 能力的状态。

    hw_accel=False:
        通过 OPENSSL_ia32cap 显式关闭 AES-NI / VAES 等 AES 相关硬件能力位。
        该设置只作用于当前 subprocess 子进程，不会污染系统环境。
    """
    env = os.environ.copy()
    if hw_accel:
        env.pop("OPENSSL_ia32cap", None)
    else:
        env["OPENSSL_ia32cap"] = "~0x200000000000000:~0x20000000000:~0x0:~0x0:~0x0"
    return env


def _run_subprocess(
    cmd: list[str],
    *,
    env: Optional[dict] = None,
    text: bool = False,
    return_metrics: bool = False,
    sample_interval_s: float = 0.001,
) -> Union[subprocess.CompletedProcess, tuple[subprocess.CompletedProcess, ProcMetrics]]:
    """
    统一执行 subprocess，失败时抛出更清晰的错误。

    新增:
        return_metrics=True 时，额外返回 ProcMetrics：
        - wall_time_ns: 墙钟时间（你看到的真实经过时间）
        - cpu_*_ns: 子进程 CPU 时间
        - peak_rss_bytes: 子进程峰值 RSS（采样近似）
    """
    start_wall_ns = time.perf_counter_ns()
    cpu_u0, cpu_s0 = _children_cpu_snapshot()

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        env=env,
    )

    try:
        ps_proc = psutil.Process(proc.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        ps_proc = None

    peak_rss = 0
    sample_count = 0

    # 先立即采一次，尽量抓住很短命的 openssl 进程
    rss = _sample_process_rss(ps_proc)
    if rss > peak_rss:
        peak_rss = rss
    if rss > 0:
        sample_count += 1

    # 轮询直到子进程结束
    while proc.poll() is None:
        rss = _sample_process_rss(ps_proc)
        if rss > peak_rss:
            peak_rss = rss
        if rss > 0:
            sample_count += 1
        time.sleep(sample_interval_s)

    stdout, stderr = proc.communicate()
    rss = _sample_process_rss(ps_proc)
    if rss > peak_rss:
        peak_rss = rss
    if rss > 0:
        sample_count += 1

    end_wall_ns = time.perf_counter_ns()
    cpu_u1, cpu_s1 = _children_cpu_snapshot()

    completed = subprocess.CompletedProcess(
        args=cmd,
        returncode=proc.returncode,
        stdout=stdout,
        stderr=stderr,
    )

    metrics = ProcMetrics(
        wall_time_ns=end_wall_ns - start_wall_ns,
        cpu_user_time_ns=int((cpu_u1 - cpu_u0) * 1e9),
        cpu_sys_time_ns=int((cpu_s1 - cpu_s0) * 1e9),
        cpu_total_time_ns=int(((cpu_u1 - cpu_u0) + (cpu_s1 - cpu_s0)) * 1e9),
        peak_rss_bytes=peak_rss,
        sample_count=sample_count,
    )

    if completed.returncode != 0:
        stderr_text = _decode_maybe(completed.stderr)
        stdout_text = _decode_maybe(completed.stdout)
        raise RuntimeError(
            f"OpenSSL 调用失败。\n"
            f"命令: {' '.join(cmd)}\n"
            f"returncode: {completed.returncode}\n"
            f"stdout:\n{stdout_text}\n"
            f"stderr:\n{stderr_text}"
        )

    if return_metrics:
        return completed, metrics
    return completed


def _validate_aes_params(key: bytes, iv: bytes, key_bits: int) -> None:
    if key_bits not in (128, 256):
        raise ValueError("key_bits 只能是 128 或 256")

    expected_key_len = 16 if key_bits == 128 else 32
    if len(key) != expected_key_len:
        raise ValueError(
            f"AES-{key_bits} 的 key 长度必须为 {expected_key_len} 字节，当前为 {len(key)} 字节"
        )

    if len(iv) != 16:
        raise ValueError(f"AES-CTR 的 iv 长度必须为 16 字节，当前为 {len(iv)} 字节")


def _validate_chacha20_params(key: bytes, iv: bytes) -> None:
    if len(key) != 32:
        raise ValueError(f"ChaCha20 的 key 长度必须为 32 字节，当前为 {len(key)} 字节")

    if len(iv) != 16:
        raise ValueError(f"ChaCha20 的 iv 长度必须为 16 字节，当前为 {len(iv)} 字节")


def _validate_sm4_params(key: bytes, iv: bytes) -> None:
    if len(key) != 16:
        raise ValueError(f"SM4 的 key 长度必须为 16 字节，当前为 {len(key)} 字节")

    if len(iv) != 16:
        raise ValueError(f"SM4-CTR 的 iv 长度必须为 16 字节，当前为 {len(iv)} 字节")


def _openssl_enc_file_mode(
    cipher_flag: str,
    key: bytes,
    iv: bytes,
    data: bytes,
    *,
    decrypt: bool = False,
    env: Optional[dict] = None,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    使用临时文件调用 openssl enc，返回处理后的 bytes 结果。
    每次调用使用独立临时目录，退出后自动清理，不会复用上次结果。

    return_metrics=True 时，返回:
        (处理结果bytes, ProcMetrics)
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_dir = Path(tmpdir)
        in_file = tmp_dir / "input.bin"
        out_file = tmp_dir / "output.bin"

        in_file.write_bytes(data)

        cmd = [
            "openssl",
            "enc",
            cipher_flag,
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
            "-in",
            str(in_file),
            "-out",
            str(out_file),
        ]

        if decrypt:
            cmd.insert(2, "-d")

        if return_metrics:
            _, metrics = _run_subprocess(
                cmd,
                env=env,
                text=False,
                return_metrics=True,
            )
            return out_file.read_bytes(), metrics

        _run_subprocess(cmd, env=env, text=False)
        return out_file.read_bytes()


# =========================
# 真实执行函数：一次加密/解密
# =========================

def aes_ctr(
    key: bytes,
    iv: bytes,
    data: bytes,
    *,
    key_bits: int = 128,
    decrypt: bool = False,
    hw_accel: bool = True,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    AES-CTR 一次真实加密/解密。

    参数:
        key            : 16 字节(AES-128) 或 32 字节(AES-256)
        iv             : 16 字节
        data           : 输入数据
        key_bits       : 128 或 256
        decrypt        : False=加密, True=解密
        hw_accel       : True=默认自动探测硬件加速; False=临时关闭 AES 硬件加速
        return_metrics : True 时返回 (结果bytes, ProcMetrics)
    """
    _validate_aes_params(key, iv, key_bits)
    env = _build_openssl_env(hw_accel=hw_accel)
    cipher_name = f"aes-{key_bits}-ctr"

    return _openssl_enc_file_mode(
        cipher_flag=f"-{cipher_name}",
        key=key,
        iv=iv,
        data=data,
        decrypt=decrypt,
        env=env,
        return_metrics=return_metrics,
    )


def chacha20(
    key: bytes,
    iv: bytes,
    data: bytes,
    *,
    decrypt: bool = False,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    ChaCha20 一次真实加密/解密。

    参数:
        key            : 32 字节
        iv             : 16 字节
        data           : 输入数据
        decrypt        : False=加密, True=解密
        return_metrics : True 时返回 (结果bytes, ProcMetrics)
    """
    _validate_chacha20_params(key, iv)

    return _openssl_enc_file_mode(
        cipher_flag="-chacha20",
        key=key,
        iv=iv,
        data=data,
        decrypt=decrypt,
        env=None,
        return_metrics=return_metrics,
    )


def sm4_ctr(
    key: bytes,
    iv: bytes,
    data: bytes,
    *,
    decrypt: bool = False,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    SM4-CTR 一次真实加密/解密。

    参数:
        key            : 16 字节
        iv             : 16 字节
        data           : 输入数据
        decrypt        : False=加密, True=解密
        return_metrics : True 时返回 (结果bytes, ProcMetrics)
    """
    _validate_sm4_params(key, iv)

    return _openssl_enc_file_mode(
        cipher_flag="-sm4-ctr",
        key=key,
        iv=iv,
        data=data,
        decrypt=decrypt,
        env=None,
        return_metrics=return_metrics,
    )


# =========================
# speed 基准函数：只做 benchmark
# =========================

def aes_ctr_speed(
    *,
    key_bits: int = 128,
    decrypt: bool = False,
    hw_accel: bool = True,
    speed_seconds: int = 2,
) -> str:
    """
    AES-CTR 基准测试。
    返回 openssl speed 的原始文本。
    """
    if key_bits not in (128, 256):
        raise ValueError("key_bits 只能是 128 或 256")

    env = _build_openssl_env(hw_accel=hw_accel)
    cipher_name = f"aes-{key_bits}-ctr"

    cmd = [
        "openssl",
        "speed",
        "-seconds",
        str(speed_seconds),
        "-evp",
        cipher_name,
    ]
    if decrypt:
        cmd.append("-decrypt")

    result = _run_subprocess(cmd, env=env, text=True)
    return result.stdout


def chacha20_speed(
    *,
    decrypt: bool = False,
    speed_seconds: int = 2,
) -> str:
    """
    ChaCha20 基准测试。
    返回 openssl speed 的原始文本。
    """
    cmd = [
        "openssl",
        "speed",
        "-seconds",
        str(speed_seconds),
        "-evp",
        "chacha20",
    ]
    if decrypt:
        cmd.append("-decrypt")

    result = _run_subprocess(cmd, text=True)
    return result.stdout


def sm4_ctr_speed(
    *,
    decrypt: bool = False,
    speed_seconds: int = 2,
) -> str:
    """
    SM4-CTR 基准测试。
    返回 openssl speed 的原始文本。
    """
    cmd = [
        "openssl",
        "speed",
        "-seconds",
        str(speed_seconds),
        "-evp",
        "sm4-ctr",
    ]
    if decrypt:
        cmd.append("-decrypt")

    result = _run_subprocess(cmd, text=True)
    return result.stdout

'''
plaintext = b"hello world"
key = os.urandom(16)
iv = os.urandom(16)

ciphertext = aes_ctr(key=key, iv=iv, data=plaintext, key_bits=128, decrypt=False, hw_accel=True)
print("ciphertext:",ciphertext)
recovered = aes_ctr(key=key, iv=iv, data=ciphertext, key_bits=128, decrypt=True, hw_accel=True)
print("recovered:",recovered)
print("正确性检验：",recovered == plaintext)
print("以下为基准测试")
print("aes_ctr_128,硬件加速on的测试结果")
print(aes_ctr_speed(key_bits=128, hw_accel=True, speed_seconds=2))
print("aes_ctr_128,硬件加速off的测试结果")
print(aes_ctr_speed(key_bits=128, hw_accel=False, speed_seconds=2))
print("chacha20的测试结果")
print(chacha20_speed(speed_seconds=2))
print("SM4的测试结果")
print(sm4_ctr_speed(speed_seconds=2))
'''