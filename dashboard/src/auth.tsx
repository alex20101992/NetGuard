import { createContext, useContext } from "react";
import type { Me } from "./api";

export const MeContext = createContext<Me | null>(null);

export function useMe() {
  const me = useContext(MeContext);
  return {
    me,
    /** Admin sau Operator: poate bloca, izola, gestiona alerte. */
    canOperate: me?.role === "Admin" || me?.role === "Operator",
    isAdmin: me?.role === "Admin",
  };
}
