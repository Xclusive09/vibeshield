import { AST_NODE_TYPES } from "@typescript-eslint/types";
import type { TSESTree } from "@typescript-eslint/typescript-estree";
import type { AstRule } from "../../types/index.js";

function isDbCall(node: TSESTree.Node): boolean {
  if (
    node.type === AST_NODE_TYPES.CallExpression &&
    node.callee.type === AST_NODE_TYPES.MemberExpression &&
    node.callee.property.type === AST_NODE_TYPES.Identifier
  ) {
    const name = node.callee.property.name;
    return ["query", "execute", "raw", "rawQuery", "createCommand", "executeQuery"].includes(name);
  }
  return false;
}

function hasDynamicTemplateArg(node: TSESTree.CallExpression): boolean {
  const firstArg = node.arguments[0];
  if (firstArg?.type === AST_NODE_TYPES.TemplateLiteral) {
    return firstArg.expressions.length > 0;
  }
  return false;
}

export const rawSqlRule: AstRule = {
  id: "VS-001",
  name: "raw-sql",
  description: "Detects raw SQL queries with dynamic template literals (SQL injection risk)",
  check: (node: TSESTree.Node): boolean => {
    if (!isDbCall(node)) return false;
    const callNode = node as TSESTree.CallExpression;
    return hasDynamicTemplateArg(callNode);
  },
};
