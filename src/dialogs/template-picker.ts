// Lets the user start a new entry from a template (built-in or their own).
import { backend } from "../services/backend";
import type { TemplateDefinition } from "../types";
import { h } from "../ui/dom";
import { svgIcon, isIconName } from "../ui/icons";
import { confirmDialog, openModal } from "../ui/modal";
import { toastError } from "../ui/toast";

/** Resolves with the chosen template, or null when the user cancels. */
export async function pickTemplate(): Promise<TemplateDefinition | null> {
  let templates = await backend.listTemplates().catch(() => [] as TemplateDefinition[]);
  if (templates.length === 0) return null;

  return new Promise((resolve) => {
    let settled = false;
    let modal: ReturnType<typeof openModal> | null = null;
    const finish = (value: TemplateDefinition | null) => {
      if (settled) return;
      settled = true;
      modal?.close();
      resolve(value);
    };

    const list = h("div", { class: "stack" });

    const removeTemplate = async (template: TemplateDefinition) => {
      const ok = await confirmDialog({
        title: `Delete "${template.name}"?`,
        message: "The template is removed. Entries already created from it keep their fields.",
        confirmLabel: "Delete",
        danger: true,
      });
      if (!ok) return;
      try {
        await backend.deleteTemplate(template.id);
        templates = templates.filter((candidate) => candidate.id !== template.id);
        render();
      } catch (error) {
        toastError(error);
      }
    };

    const card = (template: TemplateDefinition) => {
      const icon = template.icon && isIconName(template.icon) ? svgIcon(template.icon, "icon template-card__icon") : null;
      const element = h(
        "div",
        { class: "template-card", role: "button", tabindex: "0" },
        h("div", { class: "template-card__head" }, icon, h("strong", { text: template.name })),
        h("span", {
          class: "muted",
          text: template.fields.length === 0 ? "Standard fields" : `${template.fields.length} fields`,
        }),
        template.builtin
          ? null
          : h(
              "button",
              {
                type: "button",
                class: "icon-button template-card__delete",
                title: "Delete this template",
                "aria-label": "Delete this template",
              },
              svgIcon("trash"),
            ),
      );
      element.addEventListener("click", () => finish(template));
      element.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          finish(template);
        }
      });
      element.querySelector(".template-card__delete")?.addEventListener("click", (event) => {
        event.stopPropagation();
        void removeTemplate(template);
      });
      return element;
    };

    function render() {
      const byCategory = new Map<string, TemplateDefinition[]>();
      for (const template of templates) {
        const group = byCategory.get(template.category) ?? [];
        group.push(template);
        byCategory.set(template.category, group);
      }
      list.replaceChildren(
        ...Array.from(byCategory.entries()).map(([category, group]) =>
          h(
            "section",
            { class: "template-group" },
            h("h4", { text: category }),
            h("div", { class: "template-grid" }, ...group.map(card)),
          ),
        ),
      );
    }
    render();

    const content = h(
      "form",
      { class: "modal-form", onSubmit: (event: SubmitEvent) => event.preventDefault() },
      h(
        "div",
        { class: "modal-body stack" },
        h("p", { class: "muted", text: "Start from a template. Every field can still be edited afterwards." }),
        list,
      ),
      h(
        "footer",
        { class: "modal-footer" },
        h("button", { type: "button", class: "button", onClick: () => finish(null) }, "Cancel"),
      ),
    );

    modal = openModal({
      title: "New entry from template",
      size: "medium",
      content,
      onDismiss: () => {
        finish(null);
        return true;
      },
    });
  });
}