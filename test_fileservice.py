import json
import unittest
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory

from analyzer.fileservice_analyzer import FileServiceLogAnalyzer
from log_checker import load_properties


class TestFileService(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.properties = load_properties(Path(__file__).with_name("parseconfig_fileservice.properties"))
        self.properties.update(source_output_dir=str(self.root),
                               analysized_output_dir=str(self.root / "res"),
                               onlyWeekDay="N", holiday="[]")

    def check(self, *rows):
        name = f"{date.today()}_all"
        with (self.root / (name + ".txt")).open("w") as stream:
            for row in rows:
                stream.write(json.dumps({"message": f"{date.today()} {row}", "hostname": "SDS"}) + "\n")
        result = FileServiceLogAnalyzer(self.properties).batchAnalysisLog()
        report = self.root / "res" / name / f"statistics_{name}.txt"
        return result, report.read_text(encoding="utf8") if report.exists() else ""

    def test_request_counts(self):
        req = " --- 127.0.0.1 A.B Category=10 method=4 channel=-3 begin=-2 status="
        result, report = self.check("09:20:00.000"+req+"4", "09:00:00.000"+req+"4",
                                    "09:21:00.000"+req+"1", "09:22:00.000"+req+"2")
        self.assertEqual(result["state"], 0)
        self.assertIn("VDE获取文件超时:1", result["reason"])
        self.assertIn("全部应答失败条数:2", report)
        self.assertIn("部分应答成功条数:1", report)
        self.assertIn("全部应答成功条数:1", report)
        self.assertIn("A.B Category=10 channel=-3 begin=-2", report)

    def test_category_and_id(self):
        req = "09:00:00.000 user=A category=10 status=4 method="
        result, report = self.check(req+"1", req+"1", req+"3 channel=32")
        self.assertEqual(result["state"], 1)
        self.assertIn("method=1 status=4 全部应答失败条数:2", report)
        self.assertIn("A Category=10 channel=32", report)
        self.assertIn("method=3 status=4 全部应答失败条数:1", report)
        self.assertIn("重复失败条数:2", report)

    def test_rules(self):
        result, report = self.check("09:00:00.000 Vendor_2 Params error",
                                    "08:04:00.000 dir=/tmp not exists",
                                    "08:10:00.000 file=a have not file",
                                    "15:30:01.000 System start")
        self.assertEqual(result["state"], 1)
        for text in ("dir=/tmp", "file=a", "Vendor_2", "用户请求参数无法解析条数:1"):
            self.assertIn(text, report)

    def test_alarm(self):
        result, report = self.check("09:00:00.000 System start", "12:00:00.000 IOException",
                                    "16:30:00.000 RuntimeException", "16:30:01.000 Exception")
        self.assertEqual(result["state"], 0)
        self.assertEqual(len(result["reason"].splitlines()), 3)
        self.assertIn("其他Exception条数:1", report)
        self.assertTrue(list(self.root.rglob("runtime_error_upstreamError*.txt")))

    def test_gateway_threshold(self):
        self.properties["alarm.0.threshold"] = "2"
        one = "10:00:00.000 user=A IOException"
        two = "10:01:00.000 user=B IOException"
        self.assertEqual(self.check(one, one)[0]["state"], 1)
        result, report = self.check(one, two)
        self.assertEqual(result["state"], 0)
        self.assertIn("应答通道IOException条数:2--hostCount:1", result["reason"])
        self.assertNotIn("其他Exception", report)

    def test_time_range_and_priority(self):
        self.properties["alarm.1.timerange"] = "10:00:00-11:00:00"
        result, report = self.check("09:15:00.000 System start", "10:00:00.000 System start Params error")
        self.assertEqual(result["state"], 0)
        self.assertIn("盘中重启条数:1", report)
        self.assertNotIn("参数无法解析", report)

    def test_all_methods_and_states(self):
        rows = [f"10:00:00.000 --- 127.0.0.1 A.B Category=12 method={m} channel=13 begin=-2 status={s}"
                for m in (1, 3, 4) for s in (1, 2, 4)]
        result, report = self.check(*rows)
        self.assertEqual(result["state"], 1)
        for m in (1, 3, 4):
            for status in (1, 2, 4):
                self.assertEqual(report.count(f"method={m} status={status} "), 2)
        self.assertNotIn("其他请求格式", report)

    def test_timeout_boundaries(self):
        req = " user=A Category=10 method=4 channel=1 begin=2 status="
        first = "09:00:00.000"+req+"4"
        self.assertEqual(self.check(first, "09:10:00.000"+req+"4")[0]["state"], 1)
        self.assertEqual(self.check(first, "09:10:00.001"+req+"4")[0]["state"], 0)
        self.assertEqual(self.check(first, "09:05:00.000"+req+"1", "09:11:00.000"+req+"4")[0]["state"], 1)
        self.assertEqual(self.check(first, "09:05:00.000"+req+"2", "09:11:00.000"+req+"4")[0]["state"], 0)
        self.assertEqual(self.check(first, "09:11:00.000"+req.replace("channel=1","channel=3")+"4")[0]["state"], 1)

    def test_missing_file_recovery(self):
        result, report = self.check("08:21:00.000 /data/ have not file dbp1230.txt",
                                    "08:21:01.000 /data have not file other.txt",
                                    "08:22:00.000 Load file:/data/dbp1230.txt succeed.")
        self.assertEqual(result["state"], 1)
        self.assertRegex(report, r"/data/dbp1230[.]txt have not file .*已补齐")
        self.assertRegex(report, r"/data/other[.]txt have not file .*待复核")

    def test_path_types(self):
        result, report = self.check("08:00:00.000 /data/a.txt not exists",
                                    "08:01:00.000 /data/b not exist")
        self.assertEqual(result["state"], 1)
        self.assertIn("目录不存在条数:1", report)
        self.assertIn("文件不存在条数:1", report)
        self.assertRegex(report, r"/data/a.txt not exists +From:")
        self.assertRegex(report, r"/data/b not exist +From:")

    def test_load_window(self):
        result, report = self.check("07:55:00.000 file=/a have not file",
                                    "08:05:00.000 Load file:/a succeed. channel:2 begin:42",
                                    "08:00:00.000 dir=/b not exists", "08:04:00.000 dir=/b not exists",
                                    "08:05:01.000 Load file:/b succeed.")
        self.assertEqual(result["state"], 1)
        self.assertIn("报错次数:1 已补齐",report)
        self.assertIn("报错次数:2 未见同路径成功记录",report)
        self.assertIn("17:20:00 Category=10,12 计划文件数=3 未覆盖",report)

    def test_focus(self):
        _, report = self.check("08:59:59.000 Vendor_A Params error", "09:00:00.000 Vendor_A Params error")
        self.assertIn("重点时段参数异常条数:1",report)
        self.assertIn("用户请求参数无法解析条数:2",report)

    def test_excel_report(self):
        _, report = self.check("09:10:00.000 user=A Category=10 method=4 channel=1 begin=2 status=4",
                               "09:22:00.000 user=A Category=10 method=4 channel=1 begin=2 status=1",
                               "09:11:00.000 user:A IOException")
        self.assertIn(f"{date.today()}  From:09:10:00.000    To:09:22:00.000  VDE获取文件超时次数:1", report)
        self.assertIn("VDE获取文件超时次数:1  失败次数:1", report)
        self.assertIn("应答通道上下文复核条数:1", report)
        self.assertTrue(list(self.root.rglob("io_context*.txt")))
        self.assertNotRegex(report, r"To:\S+ +:\d+")

    def test_base_skip(self):
        self.assertEqual(self.check()[0]["state"], 1)
        self.assertEqual(self.check("12:00:00.000 INFO normal")[0]["state"], 1)


if __name__ == "__main__":
    unittest.main()
