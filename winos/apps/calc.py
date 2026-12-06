"""Calculatrice : évaluateur arithmétique sûr (pas d'eval) avec interface à touches."""

from __future__ import annotations

import ast
import math
import operator
import tkinter as tk

from ..style import init_app

_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
        ast.Pow: operator.pow, ast.Mod: operator.mod, ast.USub: operator.neg, ast.UAdd: operator.pos}
_FUNCS = {"sqrt": math.sqrt, "sin": math.sin, "cos": math.cos, "tan": math.tan, "log": math.log10, "ln": math.log}


def evaluate(expression: str) -> float:
    """Évalue +, -, *, /, %, ** et quelques fonctions ; lève ValueError sinon."""
    def walk(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            left, right = walk(node.left), walk(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 1000:
                raise ValueError("exposant trop grand")
            return _OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](walk(node.operand))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _FUNCS and len(node.args) == 1 and not node.keywords:
            return _FUNCS[node.func.id](walk(node.args[0]))
        if isinstance(node, ast.Name) and node.id in ("pi", "e"):
            return math.pi if node.id == "pi" else math.e
        raise ValueError("expression non autorisée")

    cleaned = expression.replace("×", "*").replace("÷", "/").replace("^", "**").replace(",", ".").replace("√", "sqrt")
    try:
        return walk(ast.parse(cleaned.strip(), mode="eval"))
    except (SyntaxError, ZeroDivisionError, OverflowError) as exc:
        raise ValueError(str(exc)) from exc


def format_number(value: float) -> str:
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e15:
        return str(int(value))
    return f"{value:.12g}".replace(".", ",")


class Calculator:
    KEYS = [["%", "CE", "C", "⌫"], ["1/x", "x²", "√", "÷"], ["7", "8", "9", "×"], ["4", "5", "6", "-"],
            ["1", "2", "3", "+"], ["±", "0", ",", "="]]

    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Calculatrice")
        self.c = self.theme.colors
        self.root.geometry("340x520")
        self.expr = ""
        self.history = tk.Label(self.root, anchor="e", bg=self.c["bg"], fg=self.c["sub"], font=self.theme.fonts["body"])
        self.history.pack(fill="x", padx=14, pady=(18, 0))
        self.display = tk.Label(self.root, text="0", anchor="e", bg=self.c["bg"], fg=self.c["text"], font=(self.theme.family, 36, "bold"))
        self.display.pack(fill="x", padx=14, pady=(0, 10))
        grid = tk.Frame(self.root, bg=self.c["bg"])
        grid.pack(fill="both", expand=True, padx=6, pady=6)
        for r, row in enumerate(self.KEYS):
            grid.rowconfigure(r, weight=1)
            for col, key in enumerate(row):
                grid.columnconfigure(col, weight=1)
                is_num = key.isdigit() or key in (",", "±")
                bg = self.theme.accent if key == "=" else (self.c["surface"] if is_num else self.c["surface2"])
                btn = tk.Button(grid, text=key, relief="flat", bg=bg, fg="#ffffff" if key == "=" else self.c["text"], activebackground=self.c["hover"],
                                font=self.theme.fonts["bold" if is_num else "body"], command=lambda k=key: self.press(k))
                btn.grid(row=r, column=col, sticky="nsew", padx=2, pady=2)
        self.root.bind("<Key>", self._key)

    def _key(self, event: tk.Event) -> None:
        char = event.char
        if char in "0123456789+-*/.%()":
            self.press({"*": "×", "/": "÷", ".": ","}.get(char, char))
        elif event.keysym in ("Return", "KP_Enter"):
            self.press("=")
        elif event.keysym == "BackSpace":
            self.press("⌫")
        elif event.keysym == "Escape":
            self.press("C")

    def press(self, key: str) -> None:
        if key in ("C", "CE"):
            self.expr = ""
            self.history.configure(text="")
        elif key == "⌫":
            self.expr = self.expr[:-1]
        elif key == "=":
            self._equals()
        elif key == "x²":
            self.expr = f"({self.expr or '0'})^2"
            self._equals()
        elif key == "√":
            self.expr = f"√({self.expr or '0'})"
            self._equals()
        elif key == "1/x":
            self.expr = f"1÷({self.expr or '0'})"
            self._equals()
        elif key == "±":
            self.expr = self.expr[1:] if self.expr.startswith("-") else "-" + self.expr
        else:
            self.expr += key
        self.display.configure(text=self.expr or "0")

    def _equals(self) -> None:
        try:
            result = format_number(evaluate(self.expr or "0"))
        except ValueError:
            self.display.configure(text="Erreur")
            self.expr = ""
            return
        self.history.configure(text=self.expr + " =")
        self.expr = result
        self.display.configure(text=result)


def run(arg: str = "") -> None:
    Calculator().root.mainloop()
