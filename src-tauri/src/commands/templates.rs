//! Entry templates: the built-in catalogue plus the user's own.
//!
//! Built-in templates are data bundled in the binary; user templates live in the
//! vault, so they are encrypted, synced and backed up like everything else.

use super::*;

use crate::models::TemplateDefinition;

/// Built-in templates plus the user's own, so the interface can offer them all.
/// Before a vault is unlocked it still returns the built-in ones.
#[tauri::command(async)]
pub fn list_templates(state: State<'_, AppState>) -> Result<Vec<TemplateDefinition>> {
    let mut templates = crate::templates::catalog().to_vec();
    if let Ok(mine) = state.with_vault(|open| {
        Ok(open
            .vault()
            .templates
            .iter()
            .map(|template| template.definition.clone())
            .collect::<Vec<_>>())
    }) {
        templates.extend(mine);
    }
    Ok(templates)
}

/// Saves a definition as a new user template. Returns its id.
#[tauri::command(async)]
pub fn create_template(app: AppHandle, state: State<'_, AppState>, definition: TemplateDefinition) -> Result<Uuid> {
    modify(&app, &state, |vault| vault.add_template(definition))
}

/// Replaces a user template's definition, keeping its id.
#[tauri::command(async)]
pub fn update_template(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Uuid,
    definition: TemplateDefinition,
) -> Result<()> {
    modify(&app, &state, |vault| vault.update_template(id, definition))
}

/// Removes a user template.
#[tauri::command(async)]
pub fn delete_template(app: AppHandle, state: State<'_, AppState>, id: Uuid) -> Result<()> {
    modify(&app, &state, |vault| vault.delete_template(id))
}