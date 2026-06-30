#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NTA 软件著作权源代码 PDF 生成脚本 (v2)
使用 reportlab 生成支持中文的 PDF
"""

import os
import sys
from pathlib import Path
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus.flowables import KeepInFrame

# 配置信息
SOFTWARE_NAME = "NTA神经终点架构系统"
VERSION = "V1.0"
AUTHOR = "王舒豪"
OUTPUT_DIR = "patent_materials/软著代码包"

# 注册中文字体
def register_chinese_fonts():
    """尝试注册系统中文字体"""
    font_paths = [
        # Windows 字体路径
        "C:/Windows/Fonts/simsun.ttc",  # 宋体
        "C:/Windows/Fonts/simhei.ttf",  # 黑体
        "C:/Windows/Fonts/msyh.ttc",    # 微软雅黑
        "C:/Windows/Fonts/simkai.ttf",  # 楷体
        # 可能的替代路径
        "C:/Windows/Fonts/simsunb.ttf",
        "C:/Windows/Fonts/nsimsun.ttc",
    ]
    
    for font_path in font_paths:
        if os.path.exists(font_path):
            try:
                font_name = os.path.basename(font_path).split('.')[0]
                pdfmetrics.registerFont(TTFont('ChineseFont', font_path))
                print(f"已注册中文字体: {font_path}")
                return 'ChineseFont'
            except Exception as e:
                print(f"注册字体失败 {font_path}: {e}")
                continue
    
    print("警告: 未找到中文字体，将使用 Courier 字体")
    return 'Courier'


def read_source_file(filepath):
    """读取源代码文件"""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return f.readlines()
    except Exception as e:
        print(f"读取文件失败 {filepath}: {e}")
        return []


def extract_code_lines(lines):
    """从格式化的源代码中提取纯代码行"""
    code_lines = []
    in_code = False
    
    for line in lines:
        # 检测代码开始（第一个行号）
        if not in_code and line.startswith("   1 |"):
            in_code = True
        
        if in_code and line.strip():
            # 跳过文件结束标记
            if line.strip().startswith("=") and "文件结束" in line:
                break
            
            # 提取代码部分（去掉行号前缀）
            if "|" in line[:6]:
                code_part = line[line.find("|")+1:]
            else:
                code_part = line
            code_lines.append(code_part.rstrip('\n\r'))
    
    return code_lines


def format_code_with_line_numbers(lines, start_line_num=1):
    """为代码添加行号"""
    formatted = []
    for i, line in enumerate(lines):
        line_num = start_line_num + i
        # 每5行显示行号
        if line_num % 5 == 0 or line_num == 1:
            prefix = f"{line_num:4d}| "
        else:
            prefix = "    | "
        formatted.append(prefix + line)
    return formatted


def create_pdf(output_path, chinese_font_name):
    """创建PDF文档"""
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2*cm,
        leftMargin=2*cm,
        topMargin=2.5*cm,
        bottomMargin=1.5*cm
    )
    
    # 创建样式
    styles = getSampleStyleSheet()
    
    # 页眉样式
    header_style = ParagraphStyle(
        'HeaderStyle',
        parent=styles['Normal'],
        fontName=chinese_font_name,
        fontSize=10,
        leading=14,
        alignment=0,  # 左对齐
    )
    
    # 页码样式
    page_num_style = ParagraphStyle(
        'PageNumStyle',
        parent=styles['Normal'],
        fontName=chinese_font_name,
        fontSize=10,
        leading=14,
        alignment=2,  # 右对齐
    )
    
    # 代码样式
    code_style = ParagraphStyle(
        'CodeStyle',
        parent=styles['Code'],
        fontName='Courier',
        fontSize=8,
        leading=11,  # 行高
        leftIndent=0,
        spaceBefore=0,
        spaceAfter=0,
    )
    
    return doc, header_style, page_num_style, code_style


def generate_page_header_footer(canvas, doc, page_num, chinese_font_name):
    """绘制页眉和页脚"""
    canvas.saveState()
    
    # 页眉左侧 - 软件名称
    canvas.setFont(chinese_font_name, 10)
    header_text = f"【{SOFTWARE_NAME} {VERSION} 源代码】"
    canvas.drawString(2*cm, A4[1] - 1.5*cm, header_text)
    
    # 页眉右侧 - 页码
    page_text = f"第 {page_num} 页 / 共 60 页"
    canvas.drawRightString(A4[0] - 2*cm, A4[1] - 1.5*cm, page_text)
    
    # 分隔线
    canvas.line(2*cm, A4[1] - 2*cm, A4[0] - 2*cm, A4[1] - 2*cm)
    
    # 页脚
    canvas.setFont(chinese_font_name, 8)
    footer_text = "软件著作权申请专用"
    canvas.drawCentredString(A4[0]/2, 1*cm, footer_text)
    
    canvas.restoreState()


def main():
    print("=" * 80)
    print("NTA 软件著作权源代码 PDF 生成器 (v2)")
    print("=" * 80)
    
    # 注册中文字体
    print("\n[1/5] 注册中文字体...")
    chinese_font = register_chinese_fonts()
    
    # 文件路径
    FRONT_SOURCE = os.path.join(OUTPUT_DIR, "source_front_30pages.txt")
    BACK_SOURCE = os.path.join(OUTPUT_DIR, "source_back_30pages.txt")
    OUTPUT_PDF = os.path.join(OUTPUT_DIR, "NTA_SourceCode_60Pages.pdf")
    
    # 检查源文件
    if not os.path.exists(FRONT_SOURCE):
        print(f"错误: 找不到前30页源文件 {FRONT_SOURCE}")
        sys.exit(1)
    if not os.path.exists(BACK_SOURCE):
        print(f"错误: 找不到后30页源文件 {BACK_SOURCE}")
        sys.exit(1)
    
    # 读取源代码
    print("\n[2/5] 读取源代码文件...")
    front_lines = read_source_file(FRONT_SOURCE)
    back_lines = read_source_file(BACK_SOURCE)
    print(f"      前30页源文件: {len(front_lines)} 行")
    print(f"      后30页源文件: {len(back_lines)} 行")
    
    # 提取代码
    print("\n[3/5] 提取代码内容...")
    front_code = extract_code_lines(front_lines)
    back_code = extract_code_lines(back_lines)
    print(f"      提取前30页代码: {len(front_code)} 行")
    print(f"      提取后30页代码: {len(back_code)} 行")
    
    # 添加行号
    front_code_numbered = format_code_with_line_numbers(front_code, 1)
    back_code_numbered = format_code_with_line_numbers(back_code, len(front_code) + 1)
    
    # 分割成每页55行
    print("\n[4/5] 分页处理...")
    lines_per_page = 55
    
    front_pages = []
    for i in range(0, len(front_code_numbered), lines_per_page):
        page = front_code_numbered[i:i + lines_per_page]
        if page:  # 确保不为空
            front_pages.append(page)
    
    back_pages = []
    for i in range(0, len(back_code_numbered), lines_per_page):
        page = back_code_numbered[i:i + lines_per_page]
        if page:
            back_pages.append(page)
    
    # 确保每部分正好30页
    while len(front_pages) < 30:
        front_pages.append(["// (续上一页)"])
    front_pages = front_pages[:30]
    
    while len(back_pages) < 30:
        back_pages.append(["// (续上一页)"])
    back_pages = back_pages[:30]
    
    print(f"      前30页: {len(front_pages)} 页")
    print(f"      后30页: {len(back_pages)} 页")
    
    # 生成PDF
    print("\n[5/5] 生成PDF文件...")
    
    # 创建简单的代码页面
    from reportlab.pdfgen import canvas as pdf_canvas
    
    c = pdf_canvas.Canvas(OUTPUT_PDF, pagesize=A4)
    width, height = A4
    
    page_num = 0
    
    # 添加前30页
    print("      添加前30页...")
    for i, page_lines in enumerate(front_pages):
        page_num += 1
        
        # 页眉
        c.setFont(chinese_font, 10)
        header_text = f"【{SOFTWARE_NAME} {VERSION} 源代码】"
        c.drawString(2*cm, height - 1.5*cm, header_text)
        
        # 页码
        page_text = f"第 {page_num} 页 / 共 60 页"
        c.drawRightString(width - 2*cm, height - 1.5*cm, page_text)
        
        # 分隔线
        c.line(2*cm, height - 2*cm, width - 2*cm, height - 2*cm)
        
        # 第一页添加特殊说明
        if i == 0:
            c.setFont(chinese_font, 9)
            c.drawString(2*cm, height - 2.5*cm, "/* 软件著作权申请 - 源代码（前30页） */")
            y_start = height - 3*cm
        else:
            y_start = height - 2.5*cm
        
        # 代码内容
        c.setFont("Courier", 8)
        y = y_start
        line_height = 0.4*cm
        
        for line in page_lines:
            # 处理特殊字符
            safe_line = ""
            for char in line:
                if ord(char) < 256:
                    safe_line += char
                else:
                    safe_line += "?"
            
            # 截断过长行
            if len(safe_line) > 100:
                safe_line = safe_line[:97] + "..."
            
            c.drawString(2*cm, y, safe_line)
            y -= line_height
            
            if y < 2*cm:  # 超出页面底部
                break
        
        # 页脚
        c.setFont(chinese_font, 8)
        c.drawCentredString(width/2, 1*cm, "软件著作权申请专用")
        
        c.showPage()
        
        if (i + 1) % 10 == 0:
            print(f"        已添加 {i + 1}/30 页")
    
    # 添加后30页
    print("      添加后30页...")
    for i, page_lines in enumerate(back_pages):
        page_num += 1
        
        # 页眉
        c.setFont(chinese_font, 10)
        header_text = f"【{SOFTWARE_NAME} {VERSION} 源代码】"
        c.drawString(2*cm, height - 1.5*cm, header_text)
        
        # 页码
        page_text = f"第 {page_num} 页 / 共 60 页"
        c.drawRightString(width - 2*cm, height - 1.5*cm, page_text)
        
        # 分隔线
        c.line(2*cm, height - 2*cm, width - 2*cm, height - 2*cm)
        
        # 第31页添加特殊说明
        if i == 0:
            c.setFont(chinese_font, 9)
            c.drawString(2*cm, height - 2.5*cm, "/* 软件著作权申请 - 源代码（后30页） */")
            y_start = height - 3*cm
        else:
            y_start = height - 2.5*cm
        
        # 代码内容
        c.setFont("Courier", 8)
        y = y_start
        line_height = 0.4*cm
        
        for line in page_lines:
            safe_line = ""
            for char in line:
                if ord(char) < 256:
                    safe_line += char
                else:
                    safe_line += "?"
            
            if len(safe_line) > 100:
                safe_line = safe_line[:97] + "..."
            
            c.drawString(2*cm, y, safe_line)
            y -= line_height
            
            if y < 2*cm:
                break
        
        # 页脚
        c.setFont(chinese_font, 8)
        c.drawCentredString(width/2, 1*cm, "软件著作权申请专用")
        
        c.showPage()
        
        if (i + 1) % 10 == 0:
            print(f"        已添加 {i + 1}/30 页")
    
    # 保存PDF
    c.save()
    
    print("\n" + "=" * 80)
    print("PDF生成完成!")
    print("=" * 80)
    print(f"\n输出文件: {OUTPUT_PDF}")
    print(f"文件大小: {os.path.getsize(OUTPUT_PDF) / 1024:.1f} KB")
    print(f"总页数: 60 页")
    print(f"\n页眉格式: 【{SOFTWARE_NAME} {VERSION} 源代码】")
    print(f"页码格式: 第 X 页 / 共 60 页")
    print("\n[完成] 文件已准备就绪，可直接用于软件著作权申请！")


if __name__ == "__main__":
    main()
