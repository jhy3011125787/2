import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import binascii


class SAES:
    # S-AES算法实现类

    # S盒
    S_BOX = [
        0x9, 0x4, 0xA, 0xB,
        0xD, 0x1, 0x8, 0x5,
        0x6, 0x2, 0x0, 0x3,
        0xC, 0xE, 0xF, 0x7
    ]

    # 逆S盒
    INV_S_BOX = [
        0xA, 0x5, 0x9, 0xB,
        0x1, 0x7, 0x8, 0xF,
        0x6, 0x0, 0x2, 0x3,
        0xC, 0x4, 0xD, 0xE
    ]

    # 列混淆矩阵
    MIX_COL_MATRIX = [
        [0x1, 0x4],
        [0x4, 0x1]
    ]

    # 逆列混淆矩阵
    INV_MIX_COL_MATRIX = [
        [0x9, 0x2],
        [0x2, 0x9]
    ]

    def __init__(self):
        self.round_keys = []

    def g_func(self, word, round_constant):
        """g函数：用于密钥扩展"""
        # 左循环移位
        rotated_word = ((word & 0xF) << 4) | ((word >> 4) & 0xF)

        # S盒替换
        sub_word = (self.S_BOX[(rotated_word >> 4) & 0xF] << 4) | self.S_BOX[rotated_word & 0xF]

        # 与轮常数异或
        return sub_word ^ round_constant

    def key_expansion(self, key):
        """密钥扩展"""
        # 初始密钥
        w0 = (key >> 8) & 0xFF
        w1 = key & 0xFF

        # 计算扩展密钥
        w2 = w0 ^ self.g_func(w1, 0x80)  # 轮常数1: 0x80
        w3 = w2 ^ w1
        w4 = w2 ^ self.g_func(w3, 0x30)  # 轮常数2: 0x30
        w5 = w4 ^ w3

        # 组合成轮密钥
        self.round_keys = [
            (w0 << 8) | w1,  # 轮密钥0
            (w2 << 8) | w3,  # 轮密钥1
            (w4 << 8) | w5  # 轮密钥2
        ]

    def sub_bytes(self, state):
        """字节替换"""
        return (self.S_BOX[(state >> 12) & 0xF] << 12) | \
            (self.S_BOX[(state >> 8) & 0xF] << 8) | \
            (self.S_BOX[(state >> 4) & 0xF] << 4) | \
            self.S_BOX[state & 0xF]

    def inv_sub_bytes(self, state):
        """逆字节替换"""
        return (self.INV_S_BOX[(state >> 12) & 0xF] << 12) | \
            (self.INV_S_BOX[(state >> 8) & 0xF] << 8) | \
            (self.INV_S_BOX[(state >> 4) & 0xF] << 4) | \
            self.INV_S_BOX[state & 0xF]

    def shift_rows(self, state):
        """行移位"""
        # 对于S-AES，只有两行，交换第二行的两个半字节
        return ((state & 0xF000) |
                ((state & 0x00F0) << 4) |
                ((state & 0x0F00) >> 4) |
                (state & 0x000F))

    def inv_shift_rows(self, state):
        """逆行移位（与行移位相同）"""
        return self.shift_rows(state)

    def gf_mult(self, a, b):
        """GF(2^4)乘法"""
        result = 0
        for _ in range(4):
            if b & 1:
                result ^= a
            a <<= 1
            if a & 0x10:
                a ^= 0x13  # x^4 + x + 1
            b >>= 1
        return result & 0xF

    def mix_columns(self, state):
        """列混淆"""
        s00 = (state >> 12) & 0xF
        s10 = (state >> 8) & 0xF
        s01 = (state >> 4) & 0xF
        s11 = state & 0xF

        # 应用列混淆矩阵
        new_s00 = self.gf_mult(self.MIX_COL_MATRIX[0][0], s00) ^ self.gf_mult(self.MIX_COL_MATRIX[0][1], s10)
        new_s10 = self.gf_mult(self.MIX_COL_MATRIX[1][0], s00) ^ self.gf_mult(self.MIX_COL_MATRIX[1][1], s10)
        new_s01 = self.gf_mult(self.MIX_COL_MATRIX[0][0], s01) ^ self.gf_mult(self.MIX_COL_MATRIX[0][1], s11)
        new_s11 = self.gf_mult(self.MIX_COL_MATRIX[1][0], s01) ^ self.gf_mult(self.MIX_COL_MATRIX[1][1], s11)

        return (new_s00 << 12) | (new_s10 << 8) | (new_s01 << 4) | new_s11

    def inv_mix_columns(self, state):
        """逆列混淆"""
        s00 = (state >> 12) & 0xF
        s10 = (state >> 8) & 0xF
        s01 = (state >> 4) & 0xF
        s11 = state & 0xF

        # 应用逆列混淆矩阵
        new_s00 = self.gf_mult(self.INV_MIX_COL_MATRIX[0][0], s00) ^ self.gf_mult(self.INV_MIX_COL_MATRIX[0][1], s10)
        new_s10 = self.gf_mult(self.INV_MIX_COL_MATRIX[1][0], s00) ^ self.gf_mult(self.INV_MIX_COL_MATRIX[1][1], s10)
        new_s01 = self.gf_mult(self.INV_MIX_COL_MATRIX[0][0], s01) ^ self.gf_mult(self.INV_MIX_COL_MATRIX[0][1], s11)
        new_s11 = self.gf_mult(self.INV_MIX_COL_MATRIX[1][0], s01) ^ self.gf_mult(self.INV_MIX_COL_MATRIX[1][1], s11)

        return (new_s00 << 12) | (new_s10 << 8) | (new_s01 << 4) | new_s11

    def add_round_key(self, state, round_key):
        """轮密钥加"""
        return state ^ round_key

    def encrypt(self, plaintext, key):
        """加密函数"""
        self.key_expansion(key)

        # 初始轮密钥加
        state = self.add_round_key(plaintext, self.round_keys[0])

        # 第1轮
        state = self.sub_bytes(state)
        state = self.shift_rows(state)
        state = self.mix_columns(state)
        state = self.add_round_key(state, self.round_keys[1])

        # 第2轮（最后一轮，无列混淆）
        state = self.sub_bytes(state)
        state = self.shift_rows(state)
        state = self.add_round_key(state, self.round_keys[2])

        return state

    def decrypt(self, ciphertext, key):
        """解密函数"""
        self.key_expansion(key)

        # 初始轮（逆序）
        state = self.add_round_key(ciphertext, self.round_keys[2])
        state = self.inv_shift_rows(state)
        state = self.inv_sub_bytes(state)

        # 第1轮
        state = self.add_round_key(state, self.round_keys[1])
        state = self.inv_mix_columns(state)
        state = self.inv_shift_rows(state)
        state = self.inv_sub_bytes(state)

        # 最终轮密钥加
        state = self.add_round_key(state, self.round_keys[0])

        return state


class SAESApp:
    """S-AES加解密应用程序GUI"""

    def __init__(self, root):
        self.root = root
        self.root.title("S-AES加解密程序")
        self.root.geometry("800x700")

        # 创建S-AES实例
        self.saes = SAES()

        # 创建标签页
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=10)

        # 创建各个标签页
        self.create_basic_tab()
        self.create_ascii_tab()
        self.create_double_encryption_tab()
        self.create_triple_encryption_tab()
        self.create_cbc_tab()

        # 创建日志文本框
        self.create_log_area()

    def create_basic_tab(self):
        """创建基本测试标签页"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="基本测试")

        # 输入框架
        input_frame = ttk.LabelFrame(tab, text="输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)

        ttk.Label(input_frame, text="16位明文(十六进制):").grid(row=0, column=0, sticky='w', pady=5)
        self.plaintext_entry = ttk.Entry(input_frame, width=20)
        self.plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.plaintext_entry.insert(0, "0000")

        ttk.Label(input_frame, text="16位密钥(十六进制):").grid(row=1, column=0, sticky='w', pady=5)
        self.key_entry = ttk.Entry(input_frame, width=20)
        self.key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.key_entry.insert(0, "0000")

        # 按钮框架
        button_frame = ttk.Frame(tab)
        button_frame.pack(fill='x', padx=10, pady=10)

        ttk.Button(button_frame, text="加密", command=self.basic_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="解密", command=self.basic_decrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="清空", command=self.clear_basic).pack(side='left', padx=5)

        # 输出框架
        output_frame = ttk.LabelFrame(tab, text="输出", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)

        self.basic_output = scrolledtext.ScrolledText(output_frame, height=10, width=70)
        self.basic_output.pack(fill='both', expand=True)

    def create_ascii_tab(self):
        """创建ASCII加解密标签页"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="ASCII加解密")

        # 输入框架
        input_frame = ttk.LabelFrame(tab, text="ASCII输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)

        ttk.Label(input_frame, text="ASCII字符串:").grid(row=0, column=0, sticky='w', pady=5)
        self.ascii_input = scrolledtext.ScrolledText(input_frame, height=3, width=50)
        self.ascii_input.grid(row=0, column=1, padx=5, pady=5)

        ttk.Label(input_frame, text="16位密钥(十六进制):").grid(row=1, column=0, sticky='w', pady=5)
        self.ascii_key_entry = ttk.Entry(input_frame, width=20)
        self.ascii_key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.ascii_key_entry.insert(0, "0000")

        # 按钮框架
        button_frame = ttk.Frame(tab)
        button_frame.pack(fill='x', padx=10, pady=10)

        ttk.Button(button_frame, text="ASCII加密", command=self.ascii_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="ASCII解密", command=self.ascii_decrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="清空", command=self.clear_ascii).pack(side='left', padx=5)

        # 输出框架
        output_frame = ttk.LabelFrame(tab, text="ASCII输出", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)

        self.ascii_output = scrolledtext.ScrolledText(output_frame, height=10, width=70)
        self.ascii_output.pack(fill='both', expand=True)

    def create_double_encryption_tab(self):
        """创建双重加密标签页"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="双重加密")

        # 输入框架
        input_frame = ttk.LabelFrame(tab, text="双重加密输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)

        ttk.Label(input_frame, text="16位明文(十六进制):").grid(row=0, column=0, sticky='w', pady=5)
        self.double_plaintext_entry = ttk.Entry(input_frame, width=20)
        self.double_plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.double_plaintext_entry.insert(0, "0000")

        ttk.Label(input_frame, text="32位密钥(十六进制):").grid(row=1, column=0, sticky='w', pady=5)
        self.double_key_entry = ttk.Entry(input_frame, width=20)
        self.double_key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.double_key_entry.insert(0, "00000000")

        # 按钮框架
        button_frame = ttk.Frame(tab)
        button_frame.pack(fill='x', padx=10, pady=10)

        ttk.Button(button_frame, text="双重加密", command=self.double_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="双重解密", command=self.double_decrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="中间相遇攻击", command=self.meet_in_middle).pack(side='left', padx=5)
        ttk.Button(button_frame, text="清空", command=self.clear_double).pack(side='left', padx=5)

        # 输出框架
        output_frame = ttk.LabelFrame(tab, text="双重加密输出", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)

        self.double_output = scrolledtext.ScrolledText(output_frame, height=10, width=70)
        self.double_output.pack(fill='both', expand=True)

    def create_triple_encryption_tab(self):
        """创建三重加密标签页"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="三重加密")

        # 输入框架
        input_frame = ttk.LabelFrame(tab, text="三重加密输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)

        ttk.Label(input_frame, text="16位明文(十六进制):").grid(row=0, column=0, sticky='w', pady=5)
        self.triple_plaintext_entry = ttk.Entry(input_frame, width=20)
        self.triple_plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.triple_plaintext_entry.insert(0, "0000")

        ttk.Label(input_frame, text="48位密钥(十六进制):").grid(row=1, column=0, sticky='w', pady=5)
        self.triple_key_entry = ttk.Entry(input_frame, width=20)
        self.triple_key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.triple_key_entry.insert(0, "000000000000")

        # 模式选择
        self.triple_mode = tk.StringVar(value="48bit")
        ttk.Radiobutton(input_frame, text="48位密钥模式", variable=self.triple_mode,
                        value="48bit").grid(row=2, column=0, sticky='w', pady=5)
        ttk.Radiobutton(input_frame, text="32位密钥模式", variable=self.triple_mode,
                        value="32bit").grid(row=2, column=1, sticky='w', pady=5)

        # 按钮框架
        button_frame = ttk.Frame(tab)
        button_frame.pack(fill='x', padx=10, pady=10)

        ttk.Button(button_frame, text="三重加密", command=self.triple_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="三重解密", command=self.triple_decrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="清空", command=self.clear_triple).pack(side='left', padx=5)

        # 输出框架
        output_frame = ttk.LabelFrame(tab, text="三重加密输出", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)

        self.triple_output = scrolledtext.ScrolledText(output_frame, height=10, width=70)
        self.triple_output.pack(fill='both', expand=True)

    def create_cbc_tab(self):
        """创建CBC模式标签页"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="CBC模式")

        # 输入框架
        input_frame = ttk.LabelFrame(tab, text="CBC模式输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)

        ttk.Label(input_frame, text="明文(十六进制，多个16位分组):").grid(row=0, column=0, sticky='w', pady=5)
        self.cbc_plaintext_entry = ttk.Entry(input_frame, width=40)
        self.cbc_plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.cbc_plaintext_entry.insert(0, "0000 1111")

        ttk.Label(input_frame, text="16位密钥(十六进制):").grid(row=1, column=0, sticky='w', pady=5)
        self.cbc_key_entry = ttk.Entry(input_frame, width=20)
        self.cbc_key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.cbc_key_entry.insert(0, "0000")

        ttk.Label(input_frame, text="16位初始向量(十六进制):").grid(row=2, column=0, sticky='w', pady=5)
        self.iv_entry = ttk.Entry(input_frame, width=20)
        self.iv_entry.grid(row=2, column=1, padx=5, pady=5)
        self.iv_entry.insert(0, "0000")

        # 按钮框架
        button_frame = ttk.Frame(tab)
        button_frame.pack(fill='x', padx=10, pady=10)

        ttk.Button(button_frame, text="CBC加密", command=self.cbc_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="CBC解密", command=self.cbc_decrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="篡改测试", command=self.cbc_tamper_test).pack(side='left', padx=5)
        ttk.Button(button_frame, text="清空", command=self.clear_cbc).pack(side='left', padx=5)

        # 输出框架
        output_frame = ttk.LabelFrame(tab, text="CBC模式输出", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)

        self.cbc_output = scrolledtext.ScrolledText(output_frame, height=10, width=70)
        self.cbc_output.pack(fill='both', expand=True)

    def create_log_area(self):
        """创建日志区域"""
        log_frame = ttk.LabelFrame(self.root, text="操作日志", padding=10)
        log_frame.pack(fill='x', padx=10, pady=5)

        self.log_text = scrolledtext.ScrolledText(log_frame, height=8, width=70)
        self.log_text.pack(fill='both', expand=True)

    def log_message(self, message):
        """添加日志消息"""
        self.log_text.insert(tk.END, f"{message}\n")
        self.log_text.see(tk.END)

    def hex_to_int(self, hex_str):
        """十六进制字符串转整数"""
        try:
            return int(hex_str, 16)
        except ValueError:
            raise ValueError("无效的十六进制数")

    def basic_encrypt(self):
        """基本加密"""
        try:
            plaintext = self.hex_to_int(self.plaintext_entry.get())
            key = self.hex_to_int(self.key_entry.get())

            if plaintext > 0xFFFF or key > 0xFFFF:
                raise ValueError("明文和密钥必须是16位")

            ciphertext = self.saes.encrypt(plaintext, key)

            output = f"明文: 0x{plaintext:04X}\n"
            output += f"密钥: 0x{key:04X}\n"
            output += f"密文: 0x{ciphertext:04X}\n"

            self.basic_output.delete(1.0, tk.END)
            self.basic_output.insert(tk.END, output)
            self.log_message("基本加密完成")

        except Exception as e:
            messagebox.showerror("错误", f"加密失败: {str(e)}")

    def basic_decrypt(self):
        """基本解密"""
        try:
            ciphertext = self.hex_to_int(self.plaintext_entry.get())
            key = self.hex_to_int(self.key_entry.get())

            if ciphertext > 0xFFFF or key > 0xFFFF:
                raise ValueError("密文和密钥必须是16位")

            plaintext = self.saes.decrypt(ciphertext, key)

            output = f"密文: 0x{ciphertext:04X}\n"
            output += f"密钥: 0x{key:04X}\n"
            output += f"明文: 0x{plaintext:04X}\n"

            self.basic_output.delete(1.0, tk.END)
            self.basic_output.insert(tk.END, output)
            self.log_message("基本解密完成")

        except Exception as e:
            messagebox.showerror("错误", f"解密失败: {str(e)}")

    def ascii_encrypt(self):
        """ASCII加密"""
        try:
            ascii_text = self.ascii_input.get(1.0, tk.END).strip()
            key = self.hex_to_int(self.ascii_key_entry.get())

            if key > 0xFFFF:
                raise ValueError("密钥必须是16位")

            # 将ASCII文本转换为16位分组
            blocks = []
            for i in range(0, len(ascii_text), 2):
                block = ascii_text[i:i + 2]
                # 填充到2字节
                if len(block) < 2:
                    block += ' ' * (2 - len(block))
                # 转换为整数
                block_int = (ord(block[0]) << 8) | ord(block[1])
                blocks.append(block_int)

            # 加密每个分组
            encrypted_blocks = []
            encrypted_ascii = ""
            for block in blocks:
                encrypted_block = self.saes.encrypt(block, key)
                encrypted_blocks.append(encrypted_block)
                # 转换为ASCII字符（可能是乱码）
                char1 = chr((encrypted_block >> 8) & 0xFF)
                char2 = chr(encrypted_block & 0xFF)
                encrypted_ascii += char1 + char2

            output = f"原始ASCII文本: {ascii_text}\n"
            output += f"密钥: 0x{key:04X}\n"
            output += f"加密后的ASCII: {encrypted_ascii}\n"
            output += f"十六进制: " + " ".join(f"{b:04X}" for b in encrypted_blocks)

            self.ascii_output.delete(1.0, tk.END)
            self.ascii_output.insert(tk.END, output)
            self.log_message("ASCII加密完成")

        except Exception as e:
            messagebox.showerror("错误", f"ASCII加密失败: {str(e)}")

    def ascii_decrypt(self):
        """ASCII解密"""
        try:
            ascii_text = self.ascii_input.get(1.0, tk.END).strip()
            key = self.hex_to_int(self.ascii_key_entry.get())

            if key > 0xFFFF:
                raise ValueError("密钥必须是16位")

            # 将ASCII文本转换为16位分组
            blocks = []
            for i in range(0, len(ascii_text), 2):
                block = ascii_text[i:i + 2]
                # 填充到2字节
                if len(block) < 2:
                    block += ' ' * (2 - len(block))
                # 转换为整数
                block_int = (ord(block[0]) << 8) | ord(block[1])
                blocks.append(block_int)

            # 解密每个分组
            decrypted_blocks = []
            decrypted_ascii = ""
            for block in blocks:
                decrypted_block = self.saes.decrypt(block, key)
                decrypted_blocks.append(decrypted_block)
                # 转换为ASCII字符
                char1 = chr((decrypted_block >> 8) & 0xFF)
                char2 = chr(decrypted_block & 0xFF)
                decrypted_ascii += char1 + char2

            output = f"加密的ASCII文本: {ascii_text}\n"
            output += f"密钥: 0x{key:04X}\n"
            output += f"解密后的ASCII: {decrypted_ascii}\n"
            output += f"十六进制: " + " ".join(f"{b:04X}" for b in decrypted_blocks)

            self.ascii_output.delete(1.0, tk.END)
            self.ascii_output.insert(tk.END, output)
            self.log_message("ASCII解密完成")

        except Exception as e:
            messagebox.showerror("错误", f"ASCII解密失败: {str(e)}")

    def double_encrypt(self):
        """双重加密 """
        try:
            plaintext = self.hex_to_int(self.double_plaintext_entry.get())
            key = self.hex_to_int(self.double_key_entry.get())

            if plaintext > 0xFFFF or key > 0xFFFFFFFF:
                raise ValueError("明文必须是16位，密钥必须是32位")

            # 拆分密钥
            key1 = (key >> 16) & 0xFFFF
            key2 = key & 0xFFFF

            # 双重加密：先用key1加密，再用key2加密
            intermediate = self.saes.encrypt(plaintext, key1)
            ciphertext = self.saes.encrypt(intermediate, key2)

            output = f"明文: 0x{plaintext:04X}\n"
            output += f"密钥: 0x{key:08X} (K1=0x{key1:04X}, K2=0x{key2:04X})\n"
            output += f"中间值: 0x{intermediate:04X}\n"
            output += f"密文: 0x{ciphertext:04X}\n"

            self.double_output.delete(1.0, tk.END)
            self.double_output.insert(tk.END, output)
            self.log_message("双重加密完成")

        except Exception as e:
            messagebox.showerror("错误", f"双重加密失败: {str(e)}")

    def double_decrypt(self):
        """双重解密"""
        try:
            ciphertext = self.hex_to_int(self.double_plaintext_entry.get())
            key = self.hex_to_int(self.double_key_entry.get())

            if ciphertext > 0xFFFF or key > 0xFFFFFFFF:
                raise ValueError("密文必须是16位，密钥必须是32位")

            # 拆分密钥
            key1 = (key >> 16) & 0xFFFF
            key2 = key & 0xFFFF

            # 双重解密：先用key2解密，再用key1解密
            intermediate = self.saes.decrypt(ciphertext, key2)
            plaintext = self.saes.decrypt(intermediate, key1)

            output = f"密文: 0x{ciphertext:04X}\n"
            output += f"密钥: 0x{key:08X} (K1=0x{key1:04X}, K2=0x{key2:04X})\n"
            output += f"中间值: 0x{intermediate:04X}\n"
            output += f"明文: 0x{plaintext:04X}\n"

            self.double_output.delete(1.0, tk.END)
            self.double_output.insert(tk.END, output)
            self.log_message("双重解密完成")

        except Exception as e:
            messagebox.showerror("错误", f"双重解密失败: {str(e)}")

    def meet_in_middle(self):
        """中间相遇攻击演示"""
        try:
            # 使用示例明文-密文对
            plaintext = 0x1234
            ciphertext = 0xC9A8  # 示例值，实际中需要已知的明文-密文对

            output = "中间相遇攻击演示\n"
            output += f"已知明文: 0x{plaintext:04X}\n"
            output += f"已知密文: 0x{ciphertext:04X}\n\n"
            output += "攻击原理:\n"
            output += "1. 用所有可能的K1加密明文，存储结果\n"
            output += "2. 用所有可能的K2解密密文，存储结果\n"
            output += "3. 查找匹配的中间值，得到K1和K2\n\n"
            output += "注意: 实际攻击需要2^16 * 2^16 = 2^32次操作\n"
            output += "这里只是演示原理，不执行完整攻击\n"

            self.double_output.delete(1.0, tk.END)
            self.double_output.insert(tk.END, output)
            self.log_message("中间相遇攻击演示完成")

        except Exception as e:
            messagebox.showerror("错误", f"中间相遇攻击演示失败: {str(e)}")

    def triple_encrypt(self):
        """三重加密"""
        try:
            plaintext = self.hex_to_int(self.triple_plaintext_entry.get())
            key = self.hex_to_int(self.triple_key_entry.get())
            mode = self.triple_mode.get()

            if plaintext > 0xFFFF:
                raise ValueError("明文必须是16位")

            if mode == "48bit" and key > 0xFFFFFFFFFFFF:
                raise ValueError("48位模式密钥必须是48位")
            elif mode == "32bit" and key > 0xFFFFFFFF:
                raise ValueError("32位模式密钥必须是32位")

            if mode == "48bit":
                # 拆分48位密钥
                key1 = (key >> 32) & 0xFFFF
                key2 = (key >> 16) & 0xFFFF
                key3 = key & 0xFFFF

                # 三重加密：E_K3(D_K2(E_K1(P)))
                step1 = self.saes.encrypt(plaintext, key1)
                step2 = self.saes.decrypt(step1, key2)
                ciphertext = self.saes.encrypt(step2, key3)

                output = f"明文: 0x{plaintext:04X}\n"
                output += f"48位密钥: 0x{key:012X} (K1=0x{key1:04X}, K2=0x{key2:04X}, K3=0x{key3:04X})\n"
                output += f"第一步加密: 0x{step1:04X}\n"
                output += f"第二步解密: 0x{step2:04X}\n"
                output += f"密文: 0x{ciphertext:04X}\n"

            else:  # 32位模式
                # 拆分32位密钥
                key1 = (key >> 16) & 0xFFFF
                key2 = key & 0xFFFF

                # 三重加密：E_K1(D_K2(E_K1(P)))
                step1 = self.saes.encrypt(plaintext, key1)
                step2 = self.saes.decrypt(step1, key2)
                ciphertext = self.saes.encrypt(step2, key1)

                output = f"明文: 0x{plaintext:04X}\n"
                output += f"32位密钥: 0x{key:08X} (K1=0x{key1:04X}, K2=0x{key2:04X})\n"
                output += f"第一步加密: 0x{step1:04X}\n"
                output += f"第二步解密: 0x{step2:04X}\n"
                output += f"密文: 0x{ciphertext:04X}\n"

            self.triple_output.delete(1.0, tk.END)
            self.triple_output.insert(tk.END, output)
            self.log_message("三重加密完成")

        except Exception as e:
            messagebox.showerror("错误", f"三重加密失败: {str(e)}")

    def triple_decrypt(self):
        """三重解密"""
        try:
            ciphertext = self.hex_to_int(self.triple_plaintext_entry.get())
            key = self.hex_to_int(self.triple_key_entry.get())
            mode = self.triple_mode.get()

            if ciphertext > 0xFFFF:
                raise ValueError("密文必须是16位")

            if mode == "48bit" and key > 0xFFFFFFFFFFFF:
                raise ValueError("48位模式密钥必须是48位")
            elif mode == "32bit" and key > 0xFFFFFFFF:
                raise ValueError("32位模式密钥必须是32位")

            if mode == "48bit":
                # 拆分48位密钥
                key1 = (key >> 32) & 0xFFFF
                key2 = (key >> 16) & 0xFFFF
                key3 = key & 0xFFFF

                # 三重解密：D_K1(E_K2(D_K3(C)))
                step1 = self.saes.decrypt(ciphertext, key3)
                step2 = self.saes.encrypt(step1, key2)
                plaintext = self.saes.decrypt(step2, key1)

                output = f"密文: 0x{ciphertext:04X}\n"
                output += f"48位密钥: 0x{key:012X} (K1=0x{key1:04X}, K2=0x{key2:04X}, K3=0x{key3:04X})\n"
                output += f"第一步解密: 0x{step1:04X}\n"
                output += f"第二步加密: 0x{step2:04X}\n"
                output += f"明文: 0x{plaintext:04X}\n"

            else:  # 32位模式
                # 拆分32位密钥
                key1 = (key >> 16) & 0xFFFF
                key2 = key & 0xFFFF

                # 三重解密：D_K1(E_K2(D_K1(C)))
                step1 = self.saes.decrypt(ciphertext, key1)
                step2 = self.saes.encrypt(step1, key2)
                plaintext = self.saes.decrypt(step2, key1)

                output = f"密文: 0x{ciphertext:04X}\n"
                output += f"32位密钥: 0x{key:08X} (K1=0x{key1:04X}, K2=0x{key2:04X})\n"
                output += f"第一步解密: 0x{step1:04X}\n"
                output += f"第二步加密: 0x{step2:04X}\n"
                output += f"明文: 0x{plaintext:04X}\n"

            self.triple_output.delete(1.0, tk.END)
            self.triple_output.insert(tk.END, output)
            self.log_message("三重解密完成")

        except Exception as e:
            messagebox.showerror("错误", f"三重解密失败: {str(e)}")

    def cbc_encrypt(self):
        """CBC模式加密"""
        try:
            # 解析输入
            plaintext_hex = self.cbc_plaintext_entry.get().split()
            plaintext_blocks = [self.hex_to_int(hex_str) for hex_str in plaintext_hex]

            key = self.hex_to_int(self.cbc_key_entry.get())
            iv = self.hex_to_int(self.iv_entry.get())

            if key > 0xFFFF or iv > 0xFFFF:
                raise ValueError("密钥和初始向量必须是16位")

            # CBC加密
            ciphertext_blocks = []
            previous_block = iv

            for plaintext in plaintext_blocks:
                # 与上一个密文块异或
                xored = plaintext ^ previous_block
                # 加密
                ciphertext = self.saes.encrypt(xored, key)
                ciphertext_blocks.append(ciphertext)
                previous_block = ciphertext

            output = f"明文分组: {' '.join(f'{b:04X}' for b in plaintext_blocks)}\n"
            output += f"密钥: 0x{key:04X}\n"
            output += f"初始向量: 0x{iv:04X}\n"
            output += f"密文分组: {' '.join(f'{b:04X}' for b in ciphertext_blocks)}\n"

            self.cbc_output.delete(1.0, tk.END)
            self.cbc_output.insert(tk.END, output)
            self.log_message("CBC加密完成")

        except Exception as e:
            messagebox.showerror("错误", f"CBC加密失败: {str(e)}")

    def cbc_decrypt(self):
        """CBC模式解密"""
        try:
            # 解析输入
            ciphertext_hex = self.cbc_plaintext_entry.get().split()
            ciphertext_blocks = [self.hex_to_int(hex_str) for hex_str in ciphertext_hex]

            key = self.hex_to_int(self.cbc_key_entry.get())
            iv = self.hex_to_int(self.iv_entry.get())

            if key > 0xFFFF or iv > 0xFFFF:
                raise ValueError("密钥和初始向量必须是16位")

            # CBC解密
            plaintext_blocks = []
            previous_block = iv

            for ciphertext in ciphertext_blocks:
                # 解密
                decrypted = self.saes.decrypt(ciphertext, key)
                # 与上一个密文块异或
                plaintext = decrypted ^ previous_block
                plaintext_blocks.append(plaintext)
                previous_block = ciphertext

            output = f"密文分组: {' '.join(f'{b:04X}' for b in ciphertext_blocks)}\n"
            output += f"密钥: 0x{key:04X}\n"
            output += f"初始向量: 0x{iv:04X}\n"
            output += f"明文分组: {' '.join(f'{b:04X}' for b in plaintext_blocks)}\n"

            self.cbc_output.delete(1.0, tk.END)
            self.cbc_output.insert(tk.END, output)
            self.log_message("CBC解密完成")

        except Exception as e:
            messagebox.showerror("错误", f"CBC解密失败: {str(e)}")

    def cbc_tamper_test(self):
        """CBC篡改测试"""
        try:
            # 使用示例数据进行篡改测试
            plaintext_blocks = [0x1234, 0x5678]
            key = 0x0000
            iv = 0x0000

            # 正常加密
            ciphertext_blocks = []
            previous_block = iv

            for plaintext in plaintext_blocks:
                xored = plaintext ^ previous_block
                ciphertext = self.saes.encrypt(xored, key)
                ciphertext_blocks.append(ciphertext)
                previous_block = ciphertext

            # 篡改第一个密文块
            tampered_ciphertext = ciphertext_blocks.copy()
            tampered_ciphertext[0] ^= 0x0100  # 篡改第一个块

            # 解密篡改后的密文
            tampered_plaintext_blocks = []
            previous_block = iv

            for ciphertext in tampered_ciphertext:
                decrypted = self.saes.decrypt(ciphertext, key)
                plaintext = decrypted ^ previous_block
                tampered_plaintext_blocks.append(plaintext)
                previous_block = ciphertext

            output = "CBC篡改测试\n\n"
            output += "正常加密:\n"
            output += f"明文: {' '.join(f'{b:04X}' for b in plaintext_blocks)}\n"
            output += f"密文: {' '.join(f'{b:04X}' for b in ciphertext_blocks)}\n\n"
            output += "篡改第一个密文块后解密:\n"
            output += f"篡改后密文: {' '.join(f'{b:04X}' for b in tampered_ciphertext)}\n"
            output += f"解密结果: {' '.join(f'{b:04X}' for b in tampered_plaintext_blocks)}\n\n"
            output += "分析:\n"
            output += "1. 第一个明文块解密错误（错误传播）\n"
            output += "2. 第二个明文块也解密错误（错误传播到下一块）\n"
            output += "3. 这体现了CBC模式的错误传播特性\n"

            self.cbc_output.delete(1.0, tk.END)
            self.cbc_output.insert(tk.END, output)
            self.log_message("CBC篡改测试完成")

        except Exception as e:
            messagebox.showerror("错误", f"CBC篡改测试失败: {str(e)}")

    def clear_basic(self):
        """清空基本测试标签页"""
        self.plaintext_entry.delete(0, tk.END)
        self.plaintext_entry.insert(0, "0000")
        self.key_entry.delete(0, tk.END)
        self.key_entry.insert(0, "0000")
        self.basic_output.delete(1.0, tk.END)

    def clear_ascii(self):
        """清空ASCII标签页"""
        self.ascii_input.delete(1.0, tk.END)
        self.ascii_key_entry.delete(0, tk.END)
        self.ascii_key_entry.insert(0, "0000")
        self.ascii_output.delete(1.0, tk.END)

    def clear_double(self):
        """清空双重加密标签页"""
        self.double_plaintext_entry.delete(0, tk.END)
        self.double_plaintext_entry.insert(0, "0000")
        self.double_key_entry.delete(0, tk.END)
        self.double_key_entry.insert(0, "00000000")
        self.double_output.delete(1.0, tk.END)

    def clear_triple(self):
        """清空三重加密标签页"""
        self.triple_plaintext_entry.delete(0, tk.END)
        self.triple_plaintext_entry.insert(0, "0000")
        self.triple_key_entry.delete(0, tk.END)
        self.triple_key_entry.insert(0, "000000000000")
        self.triple_output.delete(1.0, tk.END)

    def clear_cbc(self):
        """清空CBC标签页"""
        self.cbc_plaintext_entry.delete(0, tk.END)
        self.cbc_plaintext_entry.insert(0, "0000 1111")
        self.cbc_key_entry.delete(0, tk.END)
        self.cbc_key_entry.insert(0, "0000")
        self.iv_entry.delete(0, tk.END)
        self.iv_entry.insert(0, "0000")
        self.cbc_output.delete(1.0, tk.END)


def main():
    """主函数"""
    root = tk.Tk()
    app = SAESApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()