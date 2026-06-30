#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
向后30页源代码追加代码
"""

def read_source_file(filepath):
    """读取源代码文件"""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return f.readlines()
    except Exception as e:
        print(f"读取文件失败 {filepath}: {e}")
        return []


def append_code_to_back_pages():
    """向后30页追加代码"""
    BACK_FILE = "patent_materials/软著代码包/source_back_30pages.txt"
    EXTRA_FILE = "softcopy_clean/nta-enterprise/src/input_parser/deserializer.rs"
    
    # 读取后30页文件
    back_lines = read_source_file(BACK_FILE)
    
    # 统计当前代码行数
    in_code = False
    code_count = 0
    last_code_line_idx = 0
    for i, line in enumerate(back_lines):
        if line.startswith("   1 |"):
            in_code = True
        if in_code and line.strip() and not line.startswith("=") and "|" in line[:6]:
            code_count += 1
            last_code_line_idx = i
    
    print(f"当前后30页代码行数: {code_count}")
    
    # 读取要追加的代码
    extra_lines = read_source_file(EXTRA_FILE)
    print(f"准备追加的代码文件: {EXTRA_FILE}")
    print(f"追加代码行数: {len(extra_lines)}")
    
    # 找到最后一个代码行号
    last_line_num = code_count
    
    # 格式化追加的代码（添加行号）
    formatted_extra = []
    for i, line in enumerate(extra_lines, start=last_line_num + 1):
        # 每5行显示行号
        if i % 5 == 1:
            prefix = f"{i:4d}| "
        else:
            prefix = "    | "
        formatted_extra.append(prefix + line.rstrip('\n\r'))
    
    # 在最后一个代码行之前插入文件分隔
    insert_idx = last_code_line_idx + 1
    separator = [
        "",
        "// ==============================================================================",
        "// File: nta-enterprise/src/input_parser/deserializer.rs",
        "// ==============================================================================",
        ""
    ]
    
    # 组合新内容
    new_lines = back_lines[:insert_idx]
    new_lines.extend(separator)
    new_lines.extend(formatted_extra)
    new_lines.extend(back_lines[insert_idx:])
    
    # 保存
    with open(BACK_FILE, 'w', encoding='utf-8') as f:
        f.writelines([l + '\n' if not l.endswith('\n') else l for l in new_lines])
    
    # 重新统计
    new_back_lines = read_source_file(BACK_FILE)
    in_code = False
    new_code_count = 0
    for line in new_back_lines:
        if line.startswith("   1 |"):
            in_code = True
        if in_code and line.strip() and not line.startswith("=") and "|" in line[:6]:
            new_code_count += 1
    
    print(f"\n追加后代码行数: {new_code_count}")
    print(f"新增代码行数: {new_code_count - code_count}")
    print(f"按55行/页计算约: {new_code_count//55 + 1} 页")
    print("\n追加完成!")


if __name__ == "__main__":
    append_code_to_back_pages()
