import type { Kind } from "./core/types";
/** Four validated hues. Encoded text is a tint of text because it is text; compressed and padding are the two neutrals. */
export const KIND_COLOR: Record<Kind, string> = { padding: "#33363D", text: "#4C9BE8", encoded: "#A9CDF2", code: "#C9559F", dense: "#DDD8CB", signal: "#2FA36B", data: "#C58A00" };
export const CLASS_COLOR = ["#33363D", "#4C9BE8", "#2FA36B", "#C58A00", "#DDD8CB"];
export const CLASS_NAME = ["Zero", "Printable", "Control", "High", "0xFF"];
export const RAMP_VALUE = ["#141C26", "#4C9BE8", "#EDF5FD"], RAMP_ENTROPY = ["#1A1610", "#A87400", "#FFF1CF"];
export const rgb = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);
