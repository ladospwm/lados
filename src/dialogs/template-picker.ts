// Lets the user start a new entry from one of the built-in templates.
import { backend } from "../services/backend";
import type { TemplateDefinition } from "../types";
import { h } from "../ui/dom";
import { openModal } from "../ui/modal";

/** Resolves with the chosen template, or null when the user cancels. */
export async function pickTemplate(): Promise<TemplateDefinition | null> {
  const templates = await backend.listTemplates().catch(() => [] as TemplateDefinition[]);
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

    const byCategory = new Map<string, TemplateDefinition[]>();
    for (const template of templates) {
      const group = byCategory.get(template.category) ?? [];
      group.push(template);
      byCategory.set(template.category, group);
    }

    const content = h(
      "form",
      { class: "modal-form", onSubmit: (event: SubmitEvent) => event.preventDefault() },
      h(
        "div",
        { class: "modal-body stack" },
        h("p", { class: "muted", text: "Start from a template. Every field can still be edited afterwards." }),
        ...Array.from(byCategory.entries()).map(([category, group]) =>
          h(
            "section",
            { class: "template-group" },
            h("h4", { text: category }),
            h(
              "div",
              { class: "template-grid" },
              ...group.map((template) =>
                h(
                  "button",
                  { type: "button", class: "template-card", onClick: () => finish(template) },
                  h("strong", { text: template.name }),
                  h("span", {
                    class: "muted",
                    text: template.fields.length === 0 ? "Standard fields" : `${template.fields.length} fields`,
                  }),
                ),
              ),
            ),
          ),
        ),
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