# -*- coding: utf-8 -*-
import os
import re
import argparse
from datetime import datetime
from utils import MultiCastConnection
from analyzer.fileservice_analyzer import FileServiceLogAnalyzer
from analyzer.tx_analyzer import TxLogAnalyzer
from analyzer.auth_analyzer import AuthLogAnalyzer
from analyzer.gateway_analyzer import GatewayLogAnalyzer

def load_properties(file_path):
    properties = {}
    with open(file_path, 'r', encoding='utf-8') as file:
        for line in file:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            match = re.match(r'^([^=]+)=(.*)$', line)
            if match:
                key, value = match.groups()
                value = value.strip('"').strip()
                properties[key] = value
    return properties


def start(config_file=None):
    config_files = [config_file] if config_file else [
        'parseconfig_transaction.properties',
        'parseconfig_auth.properties',
        'parseconfig_gateway.properties',
        'parseconfig_fileservice.properties'
    ]
    for cfg_file in config_files:
        print("=============================================================")
        if not os.path.exists(cfg_file):
            print(f"配置文件 {cfg_file} 不存在，跳过。")
            continue
        print(f"正在处理配置文件: {cfg_file}")
        properties = load_properties(cfg_file)
        
        soure_log_file_name = properties.get('soure_log_file_name', '')
        if cfg_file == 'parseconfig_transaction.properties':
            analyzer = TxLogAnalyzer(properties)
        elif cfg_file == 'parseconfig_auth.properties':
            analyzer = AuthLogAnalyzer(properties)
        elif cfg_file == 'parseconfig_gateway.properties':
            analyzer = GatewayLogAnalyzer(properties)
        elif cfg_file == 'parseconfig_fileservice.properties':
            analyzer = FileServiceLogAnalyzer(properties)
        else:
            print(f"未知的日志解析类型 {soure_log_file_name}，暂时跳过")
            continue
        
        if properties.get('downloadSwitch') == 'Y':
            print(datetime.now())
            from utils.download import batchDownloadLog
            batchDownloadLog(properties)
            print(datetime.now())

        resMessage = analyzer.batchAnalysisLog()
        if properties.get('multicastSwitch', 'Y') != 'Y':
            print(resMessage)
            continue
        mes = {"host": "Static_File", "item": [{"key": "staticFileInfo", "value": [resMessage]}]}
        try:
            MultiCastConnection.sendMesssage(mes, properties.get('local_host', '127.0.0.1'), properties.get('multicast_group', ''), int(properties.get('multicast_port', 0)))
        except Exception as e:
            print(f"发送组播失败: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='自动下载并检查 SDS 日志')
    parser.add_argument(
        '--config',
        choices=('parseconfig_transaction.properties', 'parseconfig_auth.properties', 'parseconfig_gateway.properties', 'parseconfig_fileservice.properties'),
        help='只运行指定配置；不指定时依次运行 transaction、auth、gateway 和 fileservice'
    )
    args = parser.parse_args()
    start(config_file=args.config)
