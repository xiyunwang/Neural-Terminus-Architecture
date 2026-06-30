#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NTA 软件著作权源代码 PDF 生成脚本
生成符合申请要求的60页源代码PDF文档
"""

import os
import sys
from pathlib import Path
from datetime import datetime

try:
    from fpdf import FPDF
except ImportError:
    print("请先安装 fpdf2: pip install fpdf2")
    sys.exit(1)


class SourceCodePDF(FPDF):
    """源代码PDF生成器"""
    
    def __init__(self, software_name, version, author):
        super().__init__()
        self.software_name = software_name
        self.version = version
        self.author = author
        self.current_page = 0
        self.lines_per_page = 55  # 每页代码行数
        self.code_font = "Courier"  # 等宽字体
        self.code_size = 8  # 字体大小
        
    def header(self):
        """页眉 - 每页顶部"""
        self.current_page += 1
        
        # 左侧：软件名称和版本
        self.set_font("Arial", "B", 10)
        header_text = f"【{self.software_name} {self.version} 源代码】"
        self.cell(0, 10, header_text, ln=0, align="L")
        
        # 右侧：页码
        self.set_font("Arial", "", 10)
        page_text = f"第 {self.current_page} 页 / 共 60 页"
        self.cell(0, 10, page_text, ln=1, align="R")
        
        # 分隔线
        self.line(10, 18, 200, 18)
        self.ln(5)
        
    def footer(self):
        """页脚"""
        self.set_y(-15)
        self.set_font("Arial", "I", 8)
        self.cell(0, 10, f"Generated for Software Copyright Application", 0, 0, "C")
        
    def add_code_page(self, lines, is_front=True):
        """添加一页代码"""
        self.add_page()
        self.set_font(self.code_font, "", self.code_size)
        
        # 设置代码区域背景色（浅灰）
        self.set_fill_color(250, 250, 250)
        
        # 添加代码行
        line_height = 4.5  # 每行高度
        for i, line in enumerate(lines):
            # 移除行尾换行符
            line = line.rstrip('\n\r')
            
            # 处理中文字符（简单处理：替换为?避免编码问题）
            try:
                line.encode('latin-1')
            except UnicodeEncodeError:
                # 包含无法编码的字符，进行替换
                safe_line = ""
                for c in line:
                    try:
                        c.encode('latin-1')
                        safe_line += c
                    except UnicodeEncodeError:
                        safe_line += "?"
                line = safe_line
            
            # 打印代码行
            self.cell(0, line_height, line, ln=1)
            
            # 如果超过页面高度，停止
            if self.get_y() > 270:
                break


def read_source_file(filepath):
    """读取源代码文件"""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return f.readlines()
    except Exception as e:
        print(f"读取文件失败 {filepath}: {e}")
        return []


def format_code_lines(lines):
    """格式化代码行，添加行号"""
    formatted = []
    for i, line in enumerate(lines, 1):
        # 每5行显示行号
        if i % 5 == 1:
            prefix = f"{i:4d}| "
        else:
            prefix = "    | "
        formatted.append(prefix + line.rstrip('\n'))
    return formatted


def split_into_pages(lines, lines_per_page=55):
    """将代码行分割成每页的行数"""
    pages = []
    for i in range(0, len(lines), lines_per_page):
        page = lines[i:i + lines_per_page]
        pages.append(page)
    return pages


def main():
    # 配置信息
    SOFTWARE_NAME = "NTA神经终点架构系统"
    VERSION = "V1.0"
    AUTHOR = "王舒豪"
    OUTPUT_DIR = "patent_materials/软著代码包"
    
    # 源文件路径
    FRONT_SOURCE = os.path.join(OUTPUT_DIR, "source_front_30pages.txt")
    BACK_SOURCE = os.path.join(OUTPUT_DIR, "source_back_30pages.txt")
    OUTPUT_PDF = os.path.join(OUTPUT_DIR, "NTA软著源代码_60页.pdf")
    
    print("=" * 80)
    print("NTA 软件著作权源代码 PDF 生成器")
    print("=" * 80)
    print(f"\n软件名称: {SOFTWARE_NAME}")
    print(f"版本号: {VERSION}")
    print(f"开发者: {AUTHOR}")
    
    # 检查源文件
    if not os.path.exists(FRONT_SOURCE):
        print(f"\n错误: 找不到前30页源文件 {FRONT_SOURCE}")
        sys.exit(1)
    if not os.path.exists(BACK_SOURCE):
        print(f"\n错误: 找不到后30页源文件 {BACK_SOURCE}")
        sys.exit(1)
    
    # 读取源代码
    print("\n[1/4] 读取源代码文件...")
    front_lines = read_source_file(FRONT_SOURCE)
    back_lines = read_source_file(BACK_SOURCE)
    print(f"      前30页源文件: {len(front_lines)} 行")
    print(f"      后30页源文件: {len(back_lines)} 行")
    
    # 提取实际的代码行（跳过文件头）
    print("\n[2/4] 处理源代码...")
    
    # 前30页：跳过前13行文件头
    front_code_lines = []
    in_code = False
    for line in front_lines:
        if line.strip().startswith("   1 |"):
            in_code = True
        if in_code and line.strip() and not line.startswith("="):
            # 提取代码部分（去掉行号前缀）
            if "|" in line[:6]:
                code_part = line[line.find("|")+1:]
            else:
                code_part = line
            front_code_lines.append(code_part.rstrip())
    
    # 后30页：同样处理
    back_code_lines = []
    in_code = False
    for line in back_lines:
        if line.strip().startswith("   1 |"):
            in_code = True
        if in_code and line.strip() and not line.startswith("="):
            if "|" in line[:6]:
                code_part = line[line.find("|")+1:]
            else:
                code_part = line
            back_code_lines.append(code_part.rstrip())
    
    print(f"      提取前30页代码: {len(front_code_lines)} 行")
    print(f"      提取后30页代码: {len(back_code_lines)} 行")
    
    # 分割成每页55行
    print("\n[3/4] 分页处理...")
    front_pages = split_into_pages(front_code_lines, 55)
    back_pages = split_into_pages(back_code_lines, 55)
    
    # 确保每部分至少有30页
    while len(front_pages) < 30:
        front_pages.append(["// (续上一页)"])
    while len(back_pages) < 30:
        back_pages.append(["// (续上一页)"])
    
    # 只取前30页
    front_pages = front_pages[:30]
    back_pages = back_pages[:30]
    
    print(f"      前30页: {len(front_pages)} 页")
    print(f"      后30页: {len(back_pages)} 页")
    
    # 生成PDF
    print("\n[4/4] 生成PDF文件...")
    pdf = SourceCodePDF(SOFTWARE_NAME, VERSION, AUTHOR)
    
    # 添加前30页
    print("      添加前30页...")
    for i, page_lines in enumerate(front_pages, 1):
        # 第一页添加特殊说明
        if i == 1:
            page_lines = ["/* 软件著作权申请 - 源代码（前30页） */", ""] + page_lines
        pdf.add_code_page(page_lines, is_front=True)
        if i % 10 == 0:
            print(f"        已添加 {i}/30 页")
    
    # 添加后30页
    print("      添加后30页...")
    for i, page_lines in enumerate(back_pages, 1):
        # 第31页添加特殊说明
        if i == 1:
            page_lines = ["/* 软件著作权申请 - 源代码（后30页） */", ""] + page_lines
        pdf.add_code_page(page_lines, is_front=False)
        if i % 10 == 0:
            print(f"        已添加 {i}/30 页")
    
    # 保存PDF
    pdf.output(OUTPUT_PDF)
    
    print("\n" + "=" * 80)
    print("PDF生成完成!")
    print("=" * 80)
    print(f"\n输出文件: {OUTPUT_PDF}")
    print(f"文件大小: {os.path.getsize(OUTPUT_PDF) / 1024:.1f} KB")
    print(f"总页数: 60 页")
    print(f"\n页眉格式: 【{SOFTWARE_NAME} {VERSION} 源代码】")
    print(f"页码格式: 第 X 页 / 共 60 页")
    print("\n✅ 文件已准备就绪，可直接用于软件著作权申请！")


if __name__ == "__main__":
    main()
