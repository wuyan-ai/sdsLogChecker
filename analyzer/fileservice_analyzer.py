# -*- coding: utf-8 -*-
import posixpath
import re
from collections import Counter, defaultdict
from pathlib import Path
from datetime import datetime, timedelta

from analyzer.gateway_analyzer import GatewayLogAnalyzer
from common.constants import ERROR_CODE, GROUP_KEY_LEVEL_2, KEY_KEYWORDS, KEY_TIME_RANGE
from utils.timeUtils import is_within_time_range


class FileServiceLogAnalyzer(GatewayLogAnalyzer):
    """沿用 Gateway 的分析和输出流程，支持多字段组成一个二级分组。"""

    def base_fun(self, line):
        parts = line.split(None, 2)
        line_time = parts[1] if len(parts) > 1 else ''
        for keyword, rule in self.logs.items():
            match = rule['compiled_pattern'].search(line)
            if not match:
                continue
            time_range = rule[KEY_TIME_RANGE]
            if time_range and not is_within_time_range(line_time, time_range):
                continue

            result = {KEY_KEYWORDS: keyword}
            # 按配置中捕获组的顺序组合，例如 用户名、Category、channel、begin。
            fields = [value.strip() for value in match.groups() if value]
            # category 和 Category 在不同来源的日志中指向同一类别。
            fields = ["Category=" + v.split("=", 1)[1] if v.lower().startswith("category=")
                      else v for v in fields]
            if fields:
                result[GROUP_KEY_LEVEL_2] = ' '.join(fields)
            return result
        return None

    def analysisOneLogFile(self, cleaned_logs, source_log_path, statistics_file_path, analysisRes):
        # Gateway 会向列表添加结束标记，副本保证跨行检查只看到原始记录。
        results = super().analysisOneLogFile(
            cleaned_logs.copy(), source_log_path, statistics_file_path, analysisRes)
        # Gateway 二级行只有数量。仅在 FileService 补全 Excel 要求的规则名。
        report = Path(statistics_file_path)
        report.write_text(self.format_groups(report.read_text(encoding="utf-8")), encoding="utf-8")
        results = {k: self.format_groups(v) for k, v in results.items()}
        days = defaultdict(list)
        for row in cleaned_logs:
            if row.get("raw_json_str"):
                days[row["date"]].append(row)
        contexts = []
        with open(statistics_file_path, "a", encoding="utf-8") as out:
            for day, rows in sorted(days.items(), reverse=True):
                lines, count = self.review_day(day, sorted(rows, key=lambda r: r["time"]), contexts)
                out.write("\n" + "\n".join(lines) + "\n")
                results[day] = "\n".join(lines)
                if count:
                    analysisRes.update(state=0, code=ERROR_CODE["exception"])
                    analysisRes["reason"] += f"{day} VDE获取文件超时:{count}\n"
        self.outputFilteredLog(contexts, source_log_path, str(report.parent), "io_context")
        return results

    @staticmethod
    def format_groups(text):
        label = ""
        lines = []
        for line in text.splitlines(keepends=True):
            header = re.match(r"^\d{4}-\d{2}-\d{2}  From:\S+ +To:\S+ +(.+):\d+$", line)
            if header:
                label = header[1]
            elif label and line.startswith("  ") and "    From:" in line:
                line = re.sub(r"  :(\d+)$", lambda m: f"  {label}:{m[1]}", line)
            lines.append(line)
        return "".join(lines)

    @staticmethod
    def review_block(day, label, entries, note=""):
        # entries: 二级名称、首次时间、末次时间、规则数量、主机计数、补充说明
        def span(first, last):
            def clock(t):
                return t.time().isoformat(timespec="milliseconds") if t else "--"
            return f"From:{clock(first)}    To:{clock(last)}"

        hosts = Counter()
        first = min((item[1] for item in entries), default=None)
        last = max((item[2] for item in entries), default=None)
        total = sum(item[3] for item in entries)
        heading = f"{day}  {span(first, last)}  {label}:{total}"
        lines = ["=" * 138, heading + (f"  {note}" if note else "")]
        for key, start, end, count, counts, extra in entries:
            hosts.update(counts)
            line = f"  {key.ljust(40)}    {span(start, end)}  {label}:{count}"
            lines.append(line + (f"  {extra}" if extra else ""))
        return lines + [str(dict(hosts)), ""]

    def review_day(self, day, rows, contexts):
        def at(value):
            return datetime.fromisoformat(f"{day} {value}")

        limit = timedelta(seconds=int(self.properties["file.timeoutSeconds"]))
        pending, overdue = {}, []
        failures = defaultdict(list)
        focus = defaultdict(list)
        loads = defaultdict(list)
        errors = []
        output = []
        io = defaultdict(list)
        for index, row in enumerate(rows):
            msg, host = row["message"], row["hostname"]
            t = at(row["time"])
            user = re.search(r"---\s+\S+\s+([^\s,]+)|\buser(?:name)?[:=]\s*([^\s,]+)", msg, re.I)
            user = (user[1] or user[2]) if user else ""
            if "IOException" in msg:
                owner = re.search(r"user[:=]\s*(\S+?)IOException", msg)
                io[owner[1] if owner else host].append((t, host))
                contexts.append(f"{day} {row['time']} {host} 应答通道异常，邻近日志供复核\n")
                for nearby in rows[max(0, index-2):index+3]:
                    if nearby["hostname"] == host:
                        contexts.append("  " + nearby["message"] + "\n")
            if "Params error" in msg and is_within_time_range(row["time"], self.properties["file.focusRange"]):
                before = msg.partition("Params error")[0].split()
                focus[user or before[-1]].append((t, host))
            loaded = re.search(r"Load file:(\S+) succeed", msg)
            if loaded:
                loads[host, loaded[1]].append(t)
            for token in ("not exists", "not exist", "have not file"):
                if re.search(r"\b" + token + r"\b", msg):
                    path = re.search(r"\b(?:filename|file|dir|path)[:=]\s*([^\s,]+)", msg, re.I)
                    name = path[1] if path else msg.partition(token)[0].split()[-1]
                    name = name.strip("[]")
                    if token == "have not file":
                        # 服务端使用 Linux 路径，Windows 回放时也使用正斜杠。
                        filename = msg.partition(token)[2].split()
                        if filename:
                            name = posixpath.join(name, filename[0].strip("[],"))
                    errors.append((t, host, name, token))
            if not user or "method=" not in msg.lower():
                continue
            fields = {k.lower(): v for k, v in re.findall(
                r"\b(category|method|status|channel|begin)=([^\s,]+)", msg, re.I)}
            cat, method, status = (fields.get(k) for k in ("category", "method", "status"))
            channel, begin = fields.get("channel"), fields.get("begin")
            if not (method and cat and status):
                continue
            if method != "4":
                if status == "4":
                    scope = f"{user} Category={cat} method={method}"
                    if method == "3" and channel:
                        scope += f" 文件ID={channel}"
                    failures[scope].append((t, host))
                continue
            if not (channel and begin):
                continue
            # 文件名哈希不同的文件可能具有相同 MD5。跨主机重试按用户合并。
            key = (user, cat, channel, begin)
            if status == "4":
                first, _, count, origin = pending.get(key, (t, t, 0, host))
                pending[key] = (first, t, count + 1, origin)
            elif status == "1" and key in pending:
                first, last, count, origin = pending.pop(key)
                if t - first > limit:
                    overdue.append((key, first, t, count, origin, "已恢复"))
        # 没有后续成功时，只计算实际观察到的失败跨度。
        for key, (first, last, count, origin) in pending.items():
            if last - first > limit:
                overdue.append((key, first, last, count, origin, "末次失败"))

        for label, groups, minimum in (("应答通道上下文复核条数", io, 1),
                                       ("重点时段参数异常条数", focus, 1),
                                       ("重复失败条数", failures, 2)):
            entries = [(key, items[0][0], items[-1][0], len(items),
                        Counter(host for _, host in items), "")
                       for key, items in sorted(groups.items()) if len(items) >= minimum]
            if entries:
                output.extend(self.review_block(day, label, entries))
        # 超时以一次失败过程为单位，归属首次失败主机。
        entries = []
        for (user, cat, channel, begin), first, end, count, origin, state in sorted(overdue, key=lambda v: v[1]):
            key = f"{user} Category={cat} channel={channel} begin={begin}"
            extra = f"失败次数:{count} 耗时秒:{(end-first).total_seconds()} {state}"
            entries.append((key, first, end, 1, {origin: 1}, extra))
        output.extend(self.review_block(day, "VDE获取文件超时次数", entries))
        output.extend(self.review_loads(day, at, loads, errors))
        return output, len(overdue)

    def review_loads(self, day, at, loads, errors):
        margin = timedelta(seconds=int(self.properties["file.windowSeconds"]))
        start, end = at(self.properties["start_analysis"]), at(self.properties["end_analysis"])
        for item in self.properties["file.schedule"].split(";"):
            time, categories, expected = item.split("|")
            left, right = at(time) - margin, at(time) + margin
            title = f"{time} Category={categories} 计划文件数={expected}"
            if right < start or left > end:
                yield from self.review_block(day, "定时加载异常组数", [], title + " 未覆盖")
                continue
            groups = defaultdict(list)
            for t, host, name, token in errors:
                if left <= t <= right:
                    groups[host, name, token].append(t)
            entries = []
            for (host, name, token), times in groups.items():
                recovered = any(times[-1] < t <= right for t in loads.get((host, name), []))
                status = "已补齐" if recovered else "未见同路径成功记录，待复核"
                entries.append((f"{host} {name} {token}", times[0], times[-1], 1,
                                {host: 1}, f"报错次数:{len(times)} {status}"))
            yield from self.review_block(day, "定时加载异常组数", entries, title)
