import tempfile
import time
import os
import subprocess
import resource
import secrets
import psutil
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union
from gmssl import sm2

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
    仅用于“应当成功”的调用，如 sign 或密钥检查。

    return_metrics=True 时，额外返回 ProcMetrics。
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

    rss = _sample_process_rss(ps_proc)
    if rss > peak_rss:
        peak_rss = rss
    if rss > 0:
        sample_count += 1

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


def _run_verify_subprocess(
    cmd: list[str],
    *,
    env: Optional[dict] = None,
    return_metrics: bool = False,
    sample_interval_s: float = 0.001,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    """
    统一执行 verify 调用。

    返回:
        True  -> 验签成功
        False -> 验签失败
    只有真正的命令调用错误才抛异常。

    return_metrics=True 时，额外返回 ProcMetrics。
    """
    start_wall_ns = time.perf_counter_ns()
    cpu_u0, cpu_s0 = _children_cpu_snapshot()

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        ps_proc = psutil.Process(proc.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        ps_proc = None

    peak_rss = 0
    sample_count = 0

    rss = _sample_process_rss(ps_proc)
    if rss > peak_rss:
        peak_rss = rss
    if rss > 0:
        sample_count += 1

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

    metrics = ProcMetrics(
        wall_time_ns=end_wall_ns - start_wall_ns,
        cpu_user_time_ns=int((cpu_u1 - cpu_u0) * 1e9),
        cpu_sys_time_ns=int((cpu_s1 - cpu_s0) * 1e9),
        cpu_total_time_ns=int(((cpu_u1 - cpu_u0) + (cpu_s1 - cpu_s0)) * 1e9),
        peak_rss_bytes=peak_rss,
        sample_count=sample_count,
    )

    if proc.returncode == 0:
        if return_metrics:
            return True, metrics
        return True

    output = (stdout or "") + "\n" + (stderr or "")
    output_lower = output.lower()

    if (
        "signature verification failure" in output_lower
        or "verification failure" in output_lower
        or "signature verify failure" in output_lower
    ):
        if return_metrics:
            return False, metrics
        return False

    raise RuntimeError(
        f"OpenSSL 验签调用失败。\n"
        f"命令: {' '.join(cmd)}\n"
        f"returncode: {proc.returncode}\n"
        f"stdout:\n{stdout}\n"
        f"stderr:\n{stderr}"
    )

def _run_inprocess_measured(
    func,
    *args,
    sample_interval_s: float = 0.001,
    **kwargs,
) -> tuple[object, ProcMetrics]:
    """
    对当前 Python 进程内的一段函数调用做测量。
    适用于 gmssl 这类不走 subprocess 的库调用。

    返回:
        (func返回值, ProcMetrics)

    说明:
        - wall_time_ns: 墙钟时间
        - cpu_total_time_ns: 当前进程 CPU 时间增量
        - peak_rss_bytes: 当前进程 RSS 的近似峰值（后台线程采样）
    """
    proc = psutil.Process(os.getpid())

    stop_event = threading.Event()
    peak_rss = 0
    sample_count = 0

    def sampler():
        nonlocal peak_rss, sample_count
        while not stop_event.is_set():
            try:
                with proc.oneshot():
                    rss = proc.memory_info().rss
                if rss > peak_rss:
                    peak_rss = rss
                sample_count += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
                pass
            time.sleep(sample_interval_s)

    # 先记一次基线
    try:
        with proc.oneshot():
            rss0 = proc.memory_info().rss
        peak_rss = rss0
        sample_count = 1
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        peak_rss = 0
        sample_count = 0

    start_wall_ns = time.perf_counter_ns()
    start_cpu_ns = time.process_time_ns()

    t = threading.Thread(target=sampler, daemon=True)
    t.start()

    try:
        result = func(*args, **kwargs)
    finally:
        stop_event.set()
        t.join(timeout=0.1)

    # 结束后补采一次
    try:
        with proc.oneshot():
            rss1 = proc.memory_info().rss
        if rss1 > peak_rss:
            peak_rss = rss1
        sample_count += 1
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        pass

    end_wall_ns = time.perf_counter_ns()
    end_cpu_ns = time.process_time_ns()

    metrics = ProcMetrics(
        wall_time_ns=end_wall_ns - start_wall_ns,
        cpu_user_time_ns=0,
        cpu_sys_time_ns=0,
        cpu_total_time_ns=end_cpu_ns - start_cpu_ns,
        peak_rss_bytes=peak_rss,
        sample_count=sample_count,
    )

    return result, metrics

def _validate_file_path(path: str | Path, name: str) -> Path:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"{name} 不存在: {p}")
    return p


def _get_openssl_key_text(path: Path, *, public: bool) -> str:
    """
    调用 openssl pkey 读取密钥文本信息，用于检查位数/曲线。
    """
    cmd = ["openssl", "pkey"]
    if public:
        cmd += ["-pubin", "-text_pub", "-in", str(path), "-noout"]
    else:
        cmd += ["-text", "-in", str(path), "-noout"]

    result = _run_subprocess(cmd, text=True)
    return result.stdout

def _require_openssl_key_markers(
    key_text: str,
    *,
    required_any: list[str],
    object_name: str,
    forbidden_any: Optional[list[str]] = None,
) -> None:
    """
    对 openssl pkey -text/-text_pub 输出做最小但明确的类型检查。
    required_any: 至少命中其中一个 marker
    forbidden_any: 不能命中其中任意一个 marker
    """
    text_lower = key_text.lower()

    if required_any and not any(marker in text_lower for marker in required_any):
        raise ValueError(
            f"{object_name} 类型检查失败：未检测到期望标记 {required_any}。\n"
            f"OpenSSL 输出为：\n{key_text}"
        )

    if forbidden_any:
        hit = [marker for marker in forbidden_any if marker in text_lower]
        if hit:
            raise ValueError(
                f"{object_name} 类型检查失败：检测到不应出现的标记 {hit}。\n"
                f"OpenSSL 输出为：\n{key_text}"
            )

def _validate_rsa_key_file(path: str | Path, *, public: bool, rsa_bits: int) -> Path:
    """
    实际检查 RSA 密钥文件是否同时满足：
    1) 位数为本文要求的 3072 bit
    2) OpenSSL 输出确实表现为 RSA 类型，而不是误传了 EC/SM2 密钥
    """
    if rsa_bits != 3072:
        raise ValueError("本文当前 RSA 主参数固定为 3072 bit")

    p = Path(path)
    key_text = _get_openssl_key_text(p, public=public)
    text_lower = key_text.lower()

    expected_1 = f"({rsa_bits} bit"
    expected_2 = f"{rsa_bits} bit"
    if expected_1 not in text_lower and expected_2 not in text_lower:
        raise ValueError(
            f"RSA 密钥文件位数与本文设定不一致，要求为 {rsa_bits} bit，实际输出为：\n{key_text}"
        )

    _require_openssl_key_markers(
        key_text,
        required_any=["modulus:"],
        forbidden_any=["asn1 oid:", "nist curve:", "prime256v1", "p-256", "sm2"],
        object_name=f"RSA{'公钥' if public else '私钥'}",
    )

    return p


def _validate_ecdsa_key_file(path: str | Path, *, public: bool, curve_name: str) -> Path:
    """
    实际检查 ECDSA 密钥文件是否同时满足：
    1) 曲线为本文要求的 P-256
    2) 不是误传的 SM2 或 RSA 密钥
    """
    if curve_name != "P-256":
        raise ValueError("本文当前 ECDSA 主参数固定为 P-256")

    p = Path(path)
    key_text = _get_openssl_key_text(p, public=public)

    _require_openssl_key_markers(
        key_text,
        required_any=["prime256v1", "p-256"],
        forbidden_any=["sm2", "modulus:"],
        object_name=f"ECDSA(P-256){'公钥' if public else '私钥'}",
    )

    return p


def _validate_sm2_key_file(path: str | Path, *, public: bool) -> Path:
    """
    实际检查 OpenSSL 路径下的 SM2 密钥是否真的是 SM2，
    避免误把普通 ECDSA / RSA 密钥传进 SM2 接口。
    """
    p = Path(path)
    key_text = _get_openssl_key_text(p, public=public)

    _require_openssl_key_markers(
        key_text,
        required_any=["sm2"],
        forbidden_any=["modulus:"],
        object_name=f"SM2(OpenSSL){'公钥' if public else '私钥'}",
    )

    return p


def _validate_sm2_input_len_for_openssl(data: bytes) -> None:
    if len(data) != 32:
        raise ValueError(
            f"OpenSSL 标准 SM2 路径在本文中固定使用 32B 输入，当前为 {len(data)}B"
        )


def _infer_digest_name_from_len(data: bytes) -> str:
    """
    根据预生成输入长度映射摘要算法名。
    该映射主要服务于本文第五章中按输入长度展开的 RSA 预摘要实验。
    """
    mapping = {
        16: "md5",
        20: "sha1",
        28: "sha224",
        32: "sha256",
        48: "sha384",
        64: "sha512",
    }
    if len(data) not in mapping:
        raise ValueError(
            f"当前 RSA 预摘要接口不支持长度 {len(data)}B 的输入。"
            f"支持的长度为: {list(mapping.keys())}"
        )
    return mapping[len(data)]


def _openssl_sign_file_mode(
    cmd_prefix: list[str],
    data: bytes,
    *,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    统一执行 openssl pkeyutl -sign 路径。
    return_metrics=True 时，返回 (signature_bytes, ProcMetrics)
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_dir = Path(tmpdir)
        in_file = tmp_dir / "input.bin"
        sig_file = tmp_dir / "sig.bin"

        in_file.write_bytes(data)

        cmd = cmd_prefix + [
            "-in", str(in_file),
            "-out", str(sig_file),
        ]

        if return_metrics:
            _, metrics = _run_subprocess(
                cmd,
                text=False,
                return_metrics=True,
            )
            return sig_file.read_bytes(), metrics

        _run_subprocess(cmd, text=False)
        return sig_file.read_bytes()


def _openssl_verify_file_mode(
    cmd_prefix: list[str],
    data: bytes,
    signature: bytes,
    *,
    return_metrics: bool = False,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    """
    统一执行 openssl pkeyutl -verify 路径。
    return_metrics=True 时，返回 (verify_ok, ProcMetrics)
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_dir = Path(tmpdir)
        in_file = tmp_dir / "input.bin"
        sig_file = tmp_dir / "sig.bin"

        in_file.write_bytes(data)
        sig_file.write_bytes(signature)

        cmd = cmd_prefix + [
            "-in", str(in_file),
            "-sigfile", str(sig_file),
        ]

        if return_metrics:
            ok, metrics = _run_verify_subprocess(
                cmd,
                return_metrics=True,
            )
            return ok, metrics

        return _run_verify_subprocess(cmd)


# =========================
# RSA-PSS
# =========================

def rsa_pss_sign(
    private_key_path: str | Path,
    data: bytes,
    *,
    rsa_bits: int = 3072,
    digest_name: Optional[str] = None,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    RSASSA-PSS 预摘要输入签名。
    """
    priv = _validate_file_path(private_key_path, "RSA-PSS 私钥文件")
    priv = _validate_rsa_key_file(priv, public=False, rsa_bits=rsa_bits)

    if digest_name is None:
        digest_name = _infer_digest_name_from_len(data)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-sign",
        "-inkey", str(priv),
        "-pkeyopt", "rsa_padding_mode:pss",
        "-pkeyopt", f"digest:{digest_name}",
        "-pkeyopt", f"rsa_mgf1_md:{digest_name}",
        "-pkeyopt", "rsa_pss_saltlen:digest",
    ]

    return _openssl_sign_file_mode(
        cmd_prefix,
        data,
        return_metrics=return_metrics,
    )


def rsa_pss_verify(
    public_key_path: str | Path,
    data: bytes,
    signature: bytes,
    *,
    rsa_bits: int = 3072,
    digest_name: Optional[str] = None,
    return_metrics: bool = False,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    """
    RSASSA-PSS 预摘要输入验签。
    """
    pub = _validate_file_path(public_key_path, "RSA-PSS 公钥文件")
    pub = _validate_rsa_key_file(pub, public=True, rsa_bits=rsa_bits)

    if digest_name is None:
        digest_name = _infer_digest_name_from_len(data)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey", str(pub),
        "-pkeyopt", "rsa_padding_mode:pss",
        "-pkeyopt", f"digest:{digest_name}",
        "-pkeyopt", f"rsa_mgf1_md:{digest_name}",
        "-pkeyopt", "rsa_pss_saltlen:digest",
    ]

    return _openssl_verify_file_mode(
        cmd_prefix,
        data,
        signature,
        return_metrics=return_metrics,
    )


# =========================
# RSA PKCS#1 v1.5
# =========================

def rsa_pkcs1_sign(
    private_key_path: str | Path,
    data: bytes,
    *,
    rsa_bits: int = 3072,
    digest_name: Optional[str] = None,
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    RSASSA-PKCS1-v1_5 预摘要输入签名。
    """
    priv = _validate_file_path(private_key_path, "RSA-PKCS1 私钥文件")
    priv = _validate_rsa_key_file(priv, public=False, rsa_bits=rsa_bits)

    if digest_name is None:
        digest_name = _infer_digest_name_from_len(data)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-sign",
        "-inkey", str(priv),
        "-pkeyopt", "rsa_padding_mode:pkcs1",
        "-pkeyopt", f"digest:{digest_name}",
    ]

    return _openssl_sign_file_mode(
        cmd_prefix,
        data,
        return_metrics=return_metrics,
    )


def rsa_pkcs1_verify(
    public_key_path: str | Path,
    data: bytes,
    signature: bytes,
    *,
    rsa_bits: int = 3072,
    digest_name: Optional[str] = None,
    return_metrics: bool = False,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    """
    RSASSA-PKCS1-v1_5 预摘要输入验签。
    """
    pub = _validate_file_path(public_key_path, "RSA-PKCS1 公钥文件")
    pub = _validate_rsa_key_file(pub, public=True, rsa_bits=rsa_bits)

    if digest_name is None:
        digest_name = _infer_digest_name_from_len(data)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey", str(pub),
        "-pkeyopt", "rsa_padding_mode:pkcs1",
        "-pkeyopt", f"digest:{digest_name}",
    ]

    return _openssl_verify_file_mode(
        cmd_prefix,
        data,
        signature,
        return_metrics=return_metrics,
    )


# =========================
# ECDSA(P-256)
# =========================

def ecdsa_sign(
    private_key_path: str | Path,
    data: bytes,
    *,
    curve_name: str = "P-256",
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    ECDSA(P-256) 预生成输入签名。
    """
    priv = _validate_file_path(private_key_path, "ECDSA 私钥文件")
    priv = _validate_ecdsa_key_file(priv, public=False, curve_name=curve_name)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-sign",
        "-inkey", str(priv),
    ]

    return _openssl_sign_file_mode(
        cmd_prefix,
        data,
        return_metrics=return_metrics,
    )


def ecdsa_verify(
    public_key_path: str | Path,
    data: bytes,
    signature: bytes,
    *,
    curve_name: str = "P-256",
    return_metrics: bool = False,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    """
    ECDSA(P-256) 预生成输入验签。
    """
    pub = _validate_file_path(public_key_path, "ECDSA 公钥文件")
    pub = _validate_ecdsa_key_file(pub, public=True, curve_name=curve_name)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey", str(pub),
    ]

    return _openssl_verify_file_mode(
        cmd_prefix,
        data,
        signature,
        return_metrics=return_metrics,
    )


# =========================
# SM2 - OpenSSL 标准预摘要路径（第六章，固定 32B）
# =========================

def sm2_sign_openssl(
    private_key_path: str | Path,
    data: bytes,
    *,
    distid: str = "1234567812345678",
    return_metrics: bool = False,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    _ = distid
    _validate_sm2_input_len_for_openssl(data)

    priv = _validate_file_path(private_key_path, "SM2(OpenSSL) 私钥文件")
    priv = _validate_sm2_key_file(priv, public=False)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-sign",
        "-inkey", str(priv),
    ]

    return _openssl_sign_file_mode(
        cmd_prefix,
        data,
        return_metrics=return_metrics,
    )


def sm2_verify_openssl(
    public_key_path: str | Path,
    data: bytes,
    signature: bytes,
    *,
    distid: str = "1234567812345678",
    return_metrics: bool = False,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    _ = distid
    _validate_sm2_input_len_for_openssl(data)

    pub = _validate_file_path(public_key_path, "SM2(OpenSSL) 公钥文件")
    pub = _validate_sm2_key_file(pub, public=True)

    cmd_prefix = [
        "openssl", "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey", str(pub),
    ]

    return _openssl_verify_file_mode(
        cmd_prefix,
        data,
        signature,
        return_metrics=return_metrics,
    )


# =========================
# SM2 - gmssl 低层 多摘要 路径（第五章，多长度）
# =========================

def sm2_sign_gmssl(
    private_key_hex: str,
    public_key_hex: str,
    data: bytes,
    *,
    random_hex: Optional[str] = None,
    return_metrics: bool = False,
    sample_interval_s: float = 0.001,
) -> Union[bytes, tuple[bytes, ProcMetrics]]:
    """
    gmssl 低层 SM2 sign 接口。
    直接对外部给定输入 data 完成签名。
    返回 bytes 形式的原始签名（r||s）。

    return_metrics=True 时，返回:
        (signature_bytes, ProcMetrics)
    """
    crypt = sm2.CryptSM2(
        private_key=private_key_hex,
        public_key=public_key_hex,
        asn1=False,
    )

    if random_hex is None:
        random_hex = secrets.token_hex(32)

    def _sign_once() -> bytes:
        sig_hex = crypt.sign(data, random_hex)
        return bytes.fromhex(sig_hex)

    if return_metrics:
        sig_bytes, metrics = _run_inprocess_measured(
            _sign_once,
            sample_interval_s=sample_interval_s,
        )
        return sig_bytes, metrics

    return _sign_once()


def sm2_verify_gmssl(
    public_key_hex: str,
    data: bytes,
    signature: bytes,
    *,
    return_metrics: bool = False,
    sample_interval_s: float = 0.001,
) -> Union[bool, tuple[bool, ProcMetrics]]:
    """
    gmssl 低层 SM2 verify 接口。

    return_metrics=True 时，返回:
        (verify_ok, ProcMetrics)
    """
    crypt = sm2.CryptSM2(
        private_key="",
        public_key=public_key_hex,
        asn1=False,
    )

    def _verify_once() -> bool:
        return crypt.verify(signature.hex(), data)

    if return_metrics:
        ok, metrics = _run_inprocess_measured(
            _verify_once,
            sample_interval_s=sample_interval_s,
        )
        return ok, metrics

    return _verify_once()