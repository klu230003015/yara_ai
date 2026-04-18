import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from thkme.ai import AIConfig, ai_generate_yara
from thkme.yara import YaraInputs, generate_yara_rule


def _slugify_rule_name(value: str) -> str:
    value = value.strip()
    value = re.sub(r"[^A-Za-z0-9_]+", "_", value)
    value = re.sub(r"_+", "_", value).strip("_")
    if not value:
        return "rule_1"
    if value[0].isdigit():
        value = f"rule_{value}"
    return value


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("THKME - YARA AI Rule Assistant")
        self.geometry("980x720")

        self.ai_cfg = AIConfig.from_env()
        self.status_var = tk.StringVar(value="Ready.")

        self._build_ui()

    def _build_ui(self) -> None:
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.yara_tab = ttk.Frame(notebook)
        self.settings_tab = ttk.Frame(notebook)

        notebook.add(self.yara_tab, text="YARA")
        notebook.add(self.settings_tab, text="AI Settings")

        self._build_yara_tab(self.yara_tab)
        self._build_settings_tab(self.settings_tab)

        status = ttk.Label(self, textvariable=self.status_var, anchor="w")
        status.pack(fill="x", padx=10, pady=(0, 10))

    def _build_yara_tab(self, parent: ttk.Frame) -> None:
        left = ttk.Frame(parent)
        right = ttk.Frame(parent)
        left.pack(side="left", fill="y", padx=(0, 10))
        right.pack(side="left", fill="both", expand=True)

        def add_row(label: str, widget: tk.Widget) -> None:
            row = ttk.Frame(left)
            row.pack(fill="x", pady=4)
            ttk.Label(row, text=label, width=14).pack(side="left")
            widget.pack(side="left", fill="x", expand=True)

        self.y_rule_name = tk.StringVar(value="malware_sample_1")
        self.y_author = tk.StringVar(value=os.getenv("USERNAME", "user"))
        self.y_description = tk.StringVar(value="Detects suspicious artifact(s).")
        self.y_tags = tk.StringVar(value="malware,threat")
        self.y_scope = tk.StringVar(value="any")
        self.y_filetype = tk.StringVar(value="none")
        self.y_ai_hint = tk.StringVar(value="Explain what you want to detect (optional).")

        rule_entry = ttk.Entry(left, textvariable=self.y_rule_name)
        add_row("Rule name", rule_entry)
        add_row("Author", ttk.Entry(left, textvariable=self.y_author))
        add_row("Description", ttk.Entry(left, textvariable=self.y_description))
        add_row("Tags", ttk.Entry(left, textvariable=self.y_tags))

        add_row(
            "Match",
            ttk.Combobox(left, textvariable=self.y_scope, values=["any", "all"], state="readonly"),
        )
        add_row(
            "Filetype",
            ttk.Combobox(left, textvariable=self.y_filetype, values=["none", "pe", "zip", "pdf"], state="readonly"),
        )

        ttk.Label(left, text="Strings (one per line)").pack(anchor="w", pady=(10, 0))
        self.y_strings = tk.Text(left, width=42, height=14)
        self.y_strings.insert("1.0", "cmd.exe\npowershell\nhttp://\n")
        self.y_strings.pack(fill="x", pady=(2, 10))

        ttk.Label(left, text="AI hint (optional)").pack(anchor="w")
        self.y_hint = ttk.Entry(left, textvariable=self.y_ai_hint)
        self.y_hint.pack(fill="x", pady=(2, 10))

        button_row = ttk.Frame(left)
        button_row.pack(fill="x", pady=6)
        ttk.Button(button_row, text="Generate (Template)", command=self._yara_generate_template).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(button_row, text="Generate (AI)", command=self._yara_generate_ai).pack(
            side="left", padx=(8, 0), fill="x", expand=True
        )

        save_row = ttk.Frame(left)
        save_row.pack(fill="x", pady=(0, 6))
        ttk.Button(save_row, text="Save .yar", command=self._yara_save).pack(side="left", fill="x", expand=True)
        ttk.Button(save_row, text="Clear", command=lambda: self.y_output.delete("1.0", "end")).pack(
            side="left", padx=(8, 0), fill="x", expand=True
        )

        ttk.Label(right, text="Generated YARA rule").pack(anchor="w")
        self.y_output = tk.Text(right, wrap="none")
        self.y_output.pack(fill="both", expand=True, pady=(2, 0))

    def _build_settings_tab(self, parent: ttk.Frame) -> None:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, padx=10, pady=10)

        ttk.Label(frame, text="AI is optional. If not configured, Template mode still works.").pack(anchor="w")

        self.ai_provider = tk.StringVar(value=self.ai_cfg.provider)
        self.ai_base_url = tk.StringVar(value=self.ai_cfg.base_url)
        self.ai_model = tk.StringVar(value=self.ai_cfg.model)
        self.ai_api_key = tk.StringVar(value=self.ai_cfg.api_key)

        form = ttk.Frame(frame)
        form.pack(fill="x", pady=(12, 0))

        def row(label: str, var: tk.StringVar, show: str | None = None) -> None:
            r = ttk.Frame(form)
            r.pack(fill="x", pady=6)
            ttk.Label(r, text=label, width=16).pack(side="left")
            e = ttk.Entry(r, textvariable=var, show=show) if show else ttk.Entry(r, textvariable=var)
            e.pack(side="left", fill="x", expand=True)

        providers = ["none", "ollama", "openai_compat"]
        r = ttk.Frame(form)
        r.pack(fill="x", pady=6)
        ttk.Label(r, text="Provider", width=16).pack(side="left")
        ttk.Combobox(r, textvariable=self.ai_provider, values=providers, state="readonly").pack(
            side="left", fill="x", expand=True
        )

        row("Base URL", self.ai_base_url)
        row("Model", self.ai_model)
        row("API Key", self.ai_api_key, show="*")

        ttk.Button(frame, text="Apply Settings", command=self._apply_ai_settings).pack(anchor="w", pady=(12, 0))

        tips = (
            "Env vars supported:\n"
            "  THKME_AI_PROVIDER=none|ollama|openai_compat\n"
            "  THKME_AI_BASE_URL (ollama default: http://localhost:11434)\n"
            "  THKME_AI_MODEL (ollama default: llama3.1)\n"
            "  THKME_AI_API_KEY (for openai_compat)\n"
        )
        ttk.Label(frame, text=tips, justify="left").pack(anchor="w", pady=(12, 0))

    def _apply_ai_settings(self) -> None:
        self.ai_cfg = AIConfig(
            provider=self.ai_provider.get().strip() or "none",
            base_url=self.ai_base_url.get().strip(),
            model=self.ai_model.get().strip(),
            api_key=self.ai_api_key.get().strip(),
        )
        self.status_var.set(f"AI settings applied: provider={self.ai_cfg.provider}")

    def _get_yara_inputs(self) -> YaraInputs:
        strings = [s.strip() for s in self.y_strings.get("1.0", "end").splitlines() if s.strip()]
        return YaraInputs(
            rule_name=_slugify_rule_name(self.y_rule_name.get()),
            author=self.y_author.get().strip(),
            description=self.y_description.get().strip(),
            tags=[t.strip() for t in self.y_tags.get().split(",") if t.strip()],
            strings=strings,
            match_scope=self.y_scope.get(),
            filetype=self.y_filetype.get(),
        )

    def _yara_generate_template(self) -> None:
        try:
            rule = generate_yara_rule(self._get_yara_inputs())
        except Exception as e:
            messagebox.showerror("YARA generation failed", str(e))
            return
        self.y_output.delete("1.0", "end")
        self.y_output.insert("1.0", rule)
        self.status_var.set("YARA generated (template).")

    def _yara_generate_ai(self) -> None:
        if self.ai_cfg.provider == "none":
            messagebox.showinfo(
                "AI not configured",
                "AI provider is set to 'none'.\n\nGo to the AI Settings tab and set Provider to 'ollama' or 'openai_compat', then click Apply Settings.",
            )
            return
        inputs = self._get_yara_inputs()
        hint = self.y_hint.get().strip()
        self.status_var.set("Generating YARA via AI...")
        self.update_idletasks()
        try:
            rule = ai_generate_yara(cfg=self.ai_cfg, inputs=inputs, hint=hint)
        except Exception as e:
            messagebox.showerror("AI generation failed", str(e))
            self.status_var.set("AI generation failed.")
            return
        self.y_output.delete("1.0", "end")
        self.y_output.insert("1.0", rule)
        self.status_var.set("YARA generated (AI).")

    def _yara_save(self) -> None:
        content = self.y_output.get("1.0", "end").strip()
        if not content:
            messagebox.showinfo("Nothing to save", "Generate a YARA rule first.")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".yar",
            filetypes=[("YARA rules", "*.yar"), ("All files", "*.*")],
            initialfile=f"{_slugify_rule_name(self.y_rule_name.get())}.yar",
        )
        if not filename:
            return
        with open(filename, "w", encoding="utf-8") as f:
            f.write(content + "\n")
        self.status_var.set(f"Saved: {filename}")


if __name__ == "__main__":
    App().mainloop()
