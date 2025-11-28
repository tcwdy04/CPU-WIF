import base58
import time
import os
import sys
import json
from multiprocessing import Process, Manager, Value, Lock, cpu_count
import ctypes

# ================== 配置区域 ==================

TEMPLATE_WIF = "5KGpR1BwiFzdQSwneuu91e377gUynuFVnyZzKXt91Ke????????"

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# 注意：key 是“第几位”（从 1 开始，不是索引）
POSITION_CANDIDATES = {
    7: "B", #7: "B8",
    16: "n",  # 16: "nr",
    20: "9",  # 20: "9g",
    21: "1",  # 21: "1iIL",
    26: "g",  # 26: "9g",
    33: "n",  # 33: "nr",
    38: "X",  # 38: "Xx",
    41: "1",  # 41: "1LiIX",
    42: "K",  # 42: "Kk",
    43: "e",  # 43: ALPHABET,
    44: ALPHABET,
    45: ALPHABET,
    46: ALPHABET,
    47: ALPHABET,
    48: ALPHABET,
    49: ALPHABET,
    50: ALPHABET,
    51: ALPHABET,
}

# 文件名配置
TASKS_FILE = "wif_tasks.json"        # 任务定义（不会变）
STATE_FILE = "wif_state.json"        # 任务完成情况 + 进度（会更新）
FOUND_FILE = "found_wif.txt"         # 找到的 WIF 立即写入这里

# 最大任务数量（任务越多，每个任务越小，断点重复工作越少，但文件会更大）
MAX_TASKS = 100000


# ================== 基础工具函数 ==================

def wif_to_privkey(wif: str):
    raw = base58.b58decode_check(wif)  # 校验和错会抛异常
    if raw[0] != 0x80:
        raise ValueError("不是主网 WIF（version != 0x80）")
    payload = raw[1:]
    if len(payload) == 32:
        return payload, False
    elif len(payload) == 33 and payload[-1] == 0x01:
        return payload[:-1], True
    else:
        raise ValueError("WIF 长度不符合 32 或 33 字节")


def generate_candidates_safe(template: str, index_cand_map: dict):
    chars = list(template)
    length = len(chars)

    positions = []
    for idx in range(length):
        if idx in index_cand_map:
            allowed = [c for c in index_cand_map[idx] if c in ALPHABET]
            if not allowed:
                raise ValueError(f"位置索引 {idx} 的候选字符都不在 Base58 中。")
            positions.append((idx, allowed))
        else:
            positions.append((idx, [chars[idx]]))

    def backtrack(pos_index, current):
        if pos_index == len(positions):
            yield "".join(current)
            return
        idx, choices = positions[pos_index]
        for choice in choices:
            current[idx] = choice
            yield from backtrack(pos_index + 1, current)

    current = [None] * length
    yield from backtrack(0, current)


def format_time(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}秒"
    elif seconds < 3600:
        return f"{seconds / 60:.1f}分钟"
    else:
        return f"{seconds / 3600:.1f}小时"


def calculate_total_combinations(template: str, index_cand_map: dict) -> int:
    total = 1
    length = len(template)
    for idx in range(length):
        if idx in index_cand_map:
            allowed = [c for c in index_cand_map[idx] if c in ALPHABET]
            total *= len(allowed)
        else:
            total *= 1
    return total


# ================== 任务切分 & 状态管理 ==================

def build_index_cand():
    """把 POSITION_CANDIDATES 转成 0 开始索引的 index_cand，并打印信息。"""
    index_cand = {}
    print("不确定位置（人类位数 -> Python 索引）：")
    for pos, cand_str in POSITION_CANDIDATES.items():
        idx = pos - 1
        if idx < 0 or idx >= len(TEMPLATE_WIF):
            print(f"  警告: 第{pos}位 越界（长度 {len(TEMPLATE_WIF)}），忽略。")
            continue
        filtered = "".join(c for c in cand_str if c in ALPHABET)
        if not filtered:
            print(f"  警告: 第{pos}位 候选字符全部不在 Base58，忽略。")
            continue
        index_cand[idx] = filtered
        print(f"  第{pos}位 -> index {idx}  候选: {filtered}")
    print()
    if not index_cand:
        raise ValueError("有效的不确定位置为空，无法继续。")
    return index_cand


def choose_task_dims(index_cand: dict):
    """
    选择用于“切任务”的维度（索引），尽量让任务总数 <= MAX_TASKS。
    策略：优先选择候选数最多的位。
    """
    items = sorted(index_cand.items(), key=lambda kv: len(kv[1]), reverse=True)
    dims = []
    product = 1
    for idx, cand_str in items:
        c = len(cand_str)
        if product * c > MAX_TASKS:
            if dims:  # 已经有一些维度了，就停
                break
        dims.append(idx)
        product *= c
        if product >= MAX_TASKS:
            break
    if not dims:
        # 理论上不会出现，兜底
        dims.append(items[0][0])
    return dims


def create_tasks_file(index_cand: dict):
    """根据当前 TEMPLATE_WIF & index_cand 创建任务文件。"""
    print("开始生成任务定义（第一次运行或模板改变）...")

    task_dims = choose_task_dims(index_cand)
    print(f"选中的任务维度（索引）: {task_dims} (人类位数: {[d+1 for d in task_dims]})")

    # 构造 tasks：每个 task 一串字符，对应 task_dims 顺序
    # 通过简单的递归生成（维度只有 2~3 个，数量可控）
    cand_lists = [index_cand[idx] for idx in task_dims]

    tasks = []

    def dfs_task(dim_i, current_chars):
        if dim_i == len(task_dims):
            tasks.append("".join(current_chars))
            return
        for ch in cand_lists[dim_i]:
            current_chars.append(ch)
            dfs_task(dim_i + 1, current_chars)
            current_chars.pop()

    dfs_task(0, [])

    print(f"总任务数: {len(tasks):,}（每个任务内部仍有大量组合）")

    data = {
        "template_wif": TEMPLATE_WIF,
        "index_cand": {str(k): v for k, v in index_cand.items()},
        "task_dims": task_dims,
        "tasks": tasks,
    }

    with open(TASKS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    print(f"任务定义已写入 {TASKS_FILE}\n")
    return task_dims, tasks


def load_tasks_file():
    with open(TASKS_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    if data.get("template_wif") != TEMPLATE_WIF:
        raise ValueError(f"{TASKS_FILE} 中的模板与当前 TEMPLATE_WIF 不一致，请删除该文件重来。")
    index_cand = {int(k): v for k, v in data["index_cand"].items()}
    task_dims = data["task_dims"]
    tasks = data["tasks"]
    return index_cand, task_dims, tasks


def load_or_init_state(num_tasks: int):
    """载入或初始化状态（哪些任务完成、已测试数量、已找到数量）"""
    if not os.path.exists(STATE_FILE):
        tasks_done = [0] * num_tasks
        tested = 0
        found = 0
        return tasks_done, tested, found

    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        tasks_done = data.get("tasks_done", [])
        if len(tasks_done) != num_tasks:
            print("警告：任务数量已变化，旧的状态文件不再匹配，将从头开始标记任务。")
            tasks_done = [0] * num_tasks
            tested = 0
            found = 0
        else:
            tested = int(data.get("tested", 0))
            found = int(data.get("found_count", 0))
        return tasks_done, tested, found
    except Exception as e:
        print(f"警告：加载 {STATE_FILE} 失败: {e}，将重新初始化状态。")
        tasks_done = [0] * num_tasks
        return tasks_done, 0, 0


def save_state_snapshot(tasks_done, tested, found):
    """主进程周期性保存状态快照，用于断点续扫。"""
    try:
        data = {
            "tasks_done": list(tasks_done),
            "tested": int(tested),
            "found_count": int(found),
            "timestamp": time.time(),
        }
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"\n[警告] 保存状态文件失败: {e}")


# ================== Worker 进程 ==================

def worker_proc(
    worker_id: int,
    tasks,
    task_dims,
    template_wif,
    index_cand,
    current_task_idx,
    idx_lock: Lock,
    tasks_done,
    tested_global,
    tested_lock: Lock,
    found_count,
    file_lock: Lock,
):
    """
    每个 worker 从 tasks 中领取任务：
    - task 是一个字符串，对应 task_dims 上的字符
    - 任务内部用 generate_candidates_safe 遍历剩余维度
    """
    base_index_cand = {k: v for k, v in index_cand.items() if k not in task_dims}
    template_chars = list(template_wif)
    local_tested = 0
    FLUSH_BATCH = 10_000

    try:
        while True:
            # 领取下一个任务索引
            with idx_lock:
                i = current_task_idx.value
                current_task_idx.value += 1
            if i >= len(tasks):
                break

            # 已经完成的任务，跳过（可能是断点续扫时）
            if tasks_done[i] == 1:
                continue

            task_chars = tasks[i]  # 字符串，如 "aB" 或 "1X7"
            # 应用任务的固定字符到模板
            chars = template_chars.copy()
            for dim_pos, ch in zip(task_dims, task_chars):
                chars[dim_pos] = ch
            task_template = "".join(chars)

            # 遍历这个任务内部的组合
            gen = generate_candidates_safe(task_template, base_index_cand)

            for wif in gen:
                local_tested += 1

                if local_tested >= FLUSH_BATCH:
                    with tested_lock:
                        tested_global.value += local_tested
                    local_tested = 0

                try:
                    priv_bytes, compressed = wif_to_privkey(wif)
                except Exception:
                    continue

                # 合法 WIF
                with file_lock:
                    with open(FOUND_FILE, "a", encoding="utf-8") as f:
                        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Worker {worker_id} FOUND WIF\n")
                        f.write(f"WIF       : {wif}\n")
                        f.write(f"PrivKey   : {priv_bytes.hex()}\n")
                        f.write(f"Compressed: {compressed}\n")
                        f.write("-" * 60 + "\n")
                    found_count.value += 1

            # 本任务结束，把剩余的 local_tested 也刷上去
            if local_tested > 0:
                with tested_lock:
                    tested_global.value += local_tested
                local_tested = 0

            # 标记任务完成
            tasks_done[i] = 1

    except KeyboardInterrupt:
        pass
    except Exception as e:
        with file_lock:
            with open("worker_error.log", "a", encoding="utf-8") as f:
                f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Worker {worker_id} 出错: {e}\n")


# ================== 主程序 ==================

def main():
    print("基于 部分确定 + 部分模糊 的 WIF 修复工具（多进程 + 断点续扫版）")
    print("=" * 80)
    print(f"模板 WIF : {TEMPLATE_WIF}")
    print(f"长度      : {len(TEMPLATE_WIF)}\n")

    # 1) 构建 index_cand
    index_cand = build_index_cand()

    # 2) 加载 / 创建 任务定义
    if os.path.exists(TASKS_FILE):
        print(f"发现任务定义文件 {TASKS_FILE}，尝试加载...")
        index_cand_file, task_dims, tasks = load_tasks_file()
        # 检查 index_cand 是否一致（简单检查）
        if index_cand_file != index_cand:
            print("警告：任务文件中的 index_cand 与当前配置不一致，将重新生成任务文件。")
            os.remove(TASKS_FILE)
            task_dims, tasks = create_tasks_file(index_cand)
    else:
        task_dims, tasks = create_tasks_file(index_cand)

    num_tasks = len(tasks)
    print(f"任务维度: {task_dims} (人类位数: {[d+1 for d in task_dims]})")
    print(f"总任务数: {num_tasks:,}\n")

    # 3) 加载 / 初始化 状态
    tasks_done_init, tested_init, found_init = load_or_init_state(num_tasks)

    total_candidates = calculate_total_combinations(TEMPLATE_WIF, index_cand)
    print(f"理论候选总数 ≈ {total_candidates:,}")
    print(f"已完成任务数: {sum(tasks_done_init):,}/{num_tasks:,}")
    print(f"已测试组合数估计: {tested_init:,}")
    print(f"已找到合法 WIF: {found_init}\n")

    # 4) 初始化共享变量
    manager = Manager()

    tasks_done = manager.list(tasks_done_init)
    tested_global = Value(ctypes.c_ulonglong, tested_init)
    found_count = Value(ctypes.c_ulonglong, found_init)
    current_task_idx = Value(ctypes.c_int, 0)

    idx_lock = Lock()
    tested_lock = Lock()
    file_lock = Lock()

    # 初始化结果文件（追加模式，但可以在开头写一行头）
    if not os.path.exists(FOUND_FILE):
        with open(FOUND_FILE, "w", encoding="utf-8") as f:
            f.write(f"WIF Recovery Result ({time.strftime('%Y-%m-%d %H:%M:%S')})\n")
            f.write("=" * 60 + "\n")

    # 5) 启动 worker
    # 给系统留点资源
    N_WORKERS = 50

    print(f"CPU 核心数: {cpu_count()}，实际启用进程数: {N_WORKERS}\n")

    workers = []
    for wid in range(N_WORKERS):
        p = Process(
            target=worker_proc,
            args=(
                wid + 1,
                tasks,
                task_dims,
                TEMPLATE_WIF,
                index_cand,
                current_task_idx,
                idx_lock,
                tasks_done,
                tested_global,
                tested_lock,
                found_count,
                file_lock,
            ),
        )
        p.daemon = False
        p.start()
        workers.append(p)

    print(f"已启动 {len(workers)} 个 worker 进程。")
    print(f"找到合法 WIF 会立刻写入: {FOUND_FILE}")
    print(f"进度和任务状态会定期写入: {STATE_FILE}")
    print("断电 / 重启后，再运行同一个脚本，会自动从未完成任务继续。\n")

    # 6) 主进程：进度条 + 定期保存状态
    start_time = time.time()
    last_snapshot = start_time

    try:
        while True:
            alive = any(p.is_alive() for p in workers)
            tested = tested_global.value
            found = found_count.value
            done_tasks = sum(tasks_done)

            elapsed = time.time() - start_time
            speed = tested / elapsed if elapsed > 0 else 0.0
            progress = tested / total_candidates if total_candidates > 0 else 0.0
            remaining = (total_candidates - tested) / speed if speed > 0 else 0.0

            bar_len = 30
            filled = int(bar_len * progress)
            bar = "#" * filled + "-" * (bar_len - filled)

            msg = (
                f"\r进度: [{bar}] {progress * 100:6.3f}%  "
                f"已测: {tested:,}/{total_candidates:,}  "
                f"速度: {speed:,.0f}/秒  "
                f"剩余约: {format_time(remaining):>8}  "
                f"已找到: {found}  "
                f"任务完成: {done_tasks:,}/{num_tasks:,}"
            )
            print(msg, end="", flush=True)

            now = time.time()
            if now - last_snapshot >= 30:
                save_state_snapshot(tasks_done, tested, found)
                last_snapshot = now

            if not alive:
                break

            time.sleep(0.5)

        print("\n\n所有 worker 已结束。")
        print(f"最终已测试: {tested_global.value:,} / {total_candidates:,}")
        print(f"共找到合法 WIF: {found_count.value} 条，详情见 {FOUND_FILE}")

        # 最终保存一次状态
        save_state_snapshot(tasks_done, tested_global.value, found_count.value)

    except KeyboardInterrupt:
        print("\n\n收到 Ctrl+C，中止所有 worker ...")
        for p in workers:
            if p.is_alive():
                p.terminate()
        for p in workers:
            p.join()

        tested = tested_global.value
        found = found_count.value
        done_tasks = sum(tasks_done)
        print(f"当前已测试: {tested:,}/{total_candidates:,}")
        print(f"当前已找到合法 WIF: {found}")
        print(f"当前已完成任务数: {done_tasks:,}/{num_tasks:,}")
        save_state_snapshot(tasks_done, tested, found)
        print(f"状态快照已保存到 {STATE_FILE}")


if __name__ == "__main__":
    main()
