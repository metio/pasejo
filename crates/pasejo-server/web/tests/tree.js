// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Helpers that read and operate view trees the way a person would: by the
// text they see.

import { findAll, textOf } from "../js/view.js";

export const buttons = (tree) => findAll(tree, (node) => node.tag === "button");

/** The button whose text is `label`; fails when there is none or several. */
export function buttonNamed(tree, label) {
  const found = buttons(tree).filter((node) => textOf(node) === label);
  if (found.length !== 1) {
    throw new Error(`expected one button "${label}", found ${found.length} among ${buttons(tree).map(textOf).join(" | ")}`);
  }
  return found[0];
}

/** Clicks the button labelled `label` and returns what its handler returns. */
export function click(tree, label) {
  return buttonNamed(tree, label).attributes.on.click();
}

/** Clicks `label` in the one table row that contains `content`. */
export function clickInRow(tree, content, label) {
  const found = rows(tree).filter((row) => textOf(row).includes(content));
  if (found.length !== 1) {
    throw new Error(`expected one row with "${content}", found ${found.length}`);
  }
  return click(found[0], label);
}

/** Submits the `index`th form of the tree with the given control values; a boolean ticks or clears a checkbox. */
export function submit(tree, values, index = 0) {
  const forms = findAll(tree, (node) => node.tag === "form");
  const form = forms[index];
  if (!form) {
    throw new Error(`no form ${index}`);
  }
  let prevented = false;
  const elements = Object.fromEntries(Object.entries(values).map(([name, value]) => [name, typeof value === "boolean" ? { checked: value } : { value }]));
  const result = form.attributes.on.submit({ preventDefault: () => (prevented = true), target: { elements } });
  if (!prevented) {
    throw new Error("the form did not prevent the default submission");
  }
  return result;
}

/** What a browser submits for a control the person left alone. */
function initialValue(control) {
  if (control.tag !== "select") {
    return String(control.attributes.value ?? "");
  }
  const options = findAll(control, (node) => node.tag === "option");
  return (options.find((option) => option.attributes.selected) ?? options[0]).attributes.value;
}

/** Submits the only form of the tree with `values` typed or chosen in it, and every other control as shown. */
export function fill(tree, values = {}) {
  const controls = findAll(tree, (node) => ["input", "select", "textarea"].includes(node.tag));
  const shown = Object.fromEntries(controls.map((control) => [control.attributes.name, initialValue(control)]));
  const unknown = Object.keys(values).filter((name) => !Object.hasOwn(shown, name));
  if (unknown.length > 0) {
    throw new Error(`no control ${unknown.join(", ")} among ${Object.keys(shown).join(", ")}`);
  }
  return submit(tree, { ...shown, ...values });
}

export const text = textOf;

/** The table row whose text contains `content`; fails unless there is exactly one. */
export function rowOf(tree, content) {
  const found = findAll(tree, (node) => node.tag === "tr" && textOf(node).includes(content));
  if (found.length !== 1) {
    throw new Error(`expected one row with "${content}", found ${found.length}`);
  }
  return found[0];
}

/** The open confirmation, or undefined. */
export const dialog = (tree) => findAll(tree, (node) => node.attributes.role === "alertdialog")[0];

/** Whether the `save` button is disabled once the first form's controls hold `values`. */
export function saveDisabled(tree, values) {
  const [form] = findAll(tree, (node) => node.tag === "form");
  const save = { disabled: null };
  const elements = { save, ...Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { value }])) };
  form.attributes.on.input({ currentTarget: { elements } });
  return save.disabled;
}

export const rows = (tree) => findAll(tree, (node) => node.tag === "tr").slice(0);

export const alerts = (tree) => findAll(tree, (node) => node.attributes.role === "alert").map(textOf);
