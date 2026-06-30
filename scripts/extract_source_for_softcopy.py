#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NTA 软件著作权源代码提取脚本
用于生成符合软著申请要求的前30页和后30页代码

格式要求：
- 每页50行（含空行）
- 前30页约1500行
- 后30页约1500行
- 代码必须是连续的
"""

import os
from pathlib import Path
from datetime import datetime

def get_all_rs_files(source_dir):
    """获取所有.rs文件并按路径排序"""
    rs_files = []
    source_path = Path(source_dir)
    
    for file_path in source_path.rglob("*.rs"):
        # 使用相对路径进行排序，确保顺序一致
        rel_path = file_path.relative_to(source_path)
        rs_files.append((rel_path, file_path))
    
    # 按相对路径排序
    rs_files.sort(key=lambda x: str(x[0]))
    return rs_files

def merge_source_files(rs_files, source_dir):
    """合并所有源代码文件，返回总行数和代码行列表"""
    all_lines = []
    file_info = []
    
    for rel_path, abs_path in rs_files:
        try:
            with open(abs_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                line_count = len(lines)
                
                # 记录文件信息
                start_line = len(all_lines) + 1
                file_info.append({
                    'path': str(rel_path).replace('\\', '/'),
                    'lines': line_count,
                    'start': start_line,
                    'end': start_line + line_count - 1
                })
                
                # 添加文件分隔注释
                all_lines.append(f"// {'='*78}\n")
                all_lines.append(f"// File: {rel_path}\n")
                all_lines.append(f"// {'='*78}\n")
                all_lines.extend(lines)
                if not lines or not lines[-1].endswith('\n'):
                    all_lines.append('\n')
                    
        except Exception as e:
            print(f"Warning: 无法读取文件 {rel_path}: {e}")
            
    return all_lines, file_info

def extract_pages(all_lines, start_page, end_page, lines_per_page=50):
    """提取指定页范围的代码"""
    start_line = (start_page - 1) * lines_per_page
    end_line = end_page * lines_per_page
    return all_lines[start_line:end_line]

def format_code_with_line_numbers(lines, start_line_num=1):
    """为代码添加行号"""
    formatted = []
    for i, line in enumerate(lines):
        line_num = start_line_num + i
        # 每5行显示行号，其他行用空格对齐
        if line_num % 5 == 0 or line_num == 1:
            formatted.append(f"{line_num:4d} | {line.rstrip()}")
        else:
            formatted.append(f"     | {line.rstrip()}")
    return formatted

def generate_page_header(page_num, total_pages, software_name, version):
    """生成页眉"""
    return [
        f"// {'='*78}",
        f"// {software_name} V{version} - 源代码第{page_num}/{total_pages}页",
        f"// {'='*78}",
        ""
    ]

def generate_page_footer(page_num, total_pages):
    """生成页脚"""
    return [
        "",
        f"// --- 第 {page_num} 页 / 共 {total_pages} 页 ---",
        ""
    ]

def save_formatted_code(lines, output_file, software_name="NTA神经终点架构系统", version="1.0", is_front=True):
    """保存格式化的代码到文件"""
    section_name = "前30页" if is_front else "后30页"
    
    with open(output_file, 'w', encoding='utf-8') as f:
        # 写入文件头
        header = f"""{'='*80}
{software_name} V{version} - 源代码{section_name}
{'='*80}
生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
总页数: 30页 (每页50行)
编程语言: Rust

说明:
1. 本文件为软件著作权申请用源代码
2. 代码按文件路径字母顺序排列
3. 行号每5行显示一次
{'='*80}

"""
        f.write(header)
        
        # 写入带行号的代码
        for line in lines:
            f.write(line + '\n')
            
        # 写入文件尾
        footer = f"""
{'='*80}
文件结束
{'='*80}
"""
        f.write(footer)

def main():
    # 配置
    SOURCE_DIR = "softcopy_clean"
    OUTPUT_DIR = "patent_materials/软著代码包"
    SOFTWARE_NAME = "NTA神经终点架构系统"
    VERSION = "1.0"
    LINES_PER_PAGE = 50
    PAGES_PER_SECTION = 30
    
    print("=" * 80)
    print("NTA 软件著作权源代码提取脚本")
    print("=" * 80)
    
    # 确保输出目录存在
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    
    # 获取所有.rs文件
    print("\n[1/5] 扫描源代码文件...")
    rs_files = get_all_rs_files(SOURCE_DIR)
    print(f"      找到 {len(rs_files)} 个 Rust 源文件")
    
    # 合并所有源代码
    print("\n[2/5] 合并源代码...")
    all_lines, file_info = merge_source_files(rs_files, SOURCE_DIR)
    total_lines = len(all_lines)
    print(f"      总代码行数: {total_lines} 行")
    
    # 显示文件信息摘要
    print("\n[3/5] 源代码文件列表:")
    print("-" * 80)
    print(f"{'序号':<6}{'文件路径':<50}{'行数':>8}{'起始行':>10}")
    print("-" * 80)
    for i, info in enumerate(file_info[:10], 1):  # 只显示前10个
        print(f"{i:<6}{info['path']:<50}{info['lines']:>8}{info['start']:>10}")
    if len(file_info) > 10:
        print(f"... 还有 {len(file_info) - 10} 个文件")
    print("-" * 80)
    
    # 提取前30页（1500行）
    print("\n[4/5] 提取前30页代码...")
    front_start = 0
    front_end = LINES_PER_PAGE * PAGES_PER_SECTION
    front_lines = all_lines[front_start:front_end]
    front_formatted = format_code_with_line_numbers(front_lines, start_line_num=1)
    
    # 确定哪些文件包含在前30页中
    front_files = [f for f in file_info if f['start'] <= front_end]
    print(f"      前30页包含 {len(front_files)} 个文件，共 {len(front_lines)} 行")
    for f in front_files[-3:]:  # 显示最后3个文件
        print(f"      - {f['path']} ({f['lines']} 行)")
    
    # 提取后30页（1500行）
    print("\n[5/5] 提取后30页代码...")
    back_start = total_lines - (LINES_PER_PAGE * PAGES_PER_SECTION)
    back_end = total_lines
    back_lines = all_lines[back_start:back_end]
    back_formatted = format_code_with_line_numbers(back_lines, start_line_num=1)
    
    # 确定哪些文件包含在后30页中
    back_files = [f for f in file_info if f['end'] >= back_start]
    print(f"      后30页包含 {len(back_files)} 个文件，共 {len(back_lines)} 行")
    for f in back_files[:3]:  # 显示前3个文件
        print(f"      - {f['path']} ({f['lines']} 行)")
    
    # 保存文件
    front_output = os.path.join(OUTPUT_DIR, "source_front_30pages.txt")
    back_output = os.path.join(OUTPUT_DIR, "source_back_30pages.txt")
    
    save_formatted_code(front_formatted, front_output, SOFTWARE_NAME, VERSION, is_front=True)
    save_formatted_code(back_formatted, back_output, SOFTWARE_NAME, VERSION, is_front=False)
    
    print("\n" + "=" * 80)
    print("源代码提取完成!")
    print("=" * 80)
    print(f"\n输出文件:")
    print(f"  [前30页] {front_output}")
    print(f"     - 文件大小: {os.path.getsize(front_output) / 1024:.1f} KB")
    print(f"     - 代码行数: {len(front_lines)} 行")
    print(f"  [后30页] {back_output}")
    print(f"     - 文件大小: {os.path.getsize(back_output) / 1024:.1f} KB")
    print(f"     - 代码行数: {len(back_lines)} 行")
    
    # 生成提取说明更新
    print("\n前30页包含的主要文件:")
    for f in front_files:
        print(f"  - {f['path']}")
        
    print("\n后30页包含的主要文件:")
    for f in back_files:
        print(f"  - {f['path']}")

if __name__ == "__main__":
    main()
