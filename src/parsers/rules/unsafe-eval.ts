import { AST_NODE_TYPES } from '@typescript-eslint/types';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule } from '../../types/index.js';

export const unsafeEvalRule: AstRule = {
  id: 'VS-003',
  name: 'unsafe-eval',
  description: 'Detects use of eval() or Function() constructor (code injection risk)',
  check: (node: TSESTree.Node): boolean => {
    if (node.type === AST_NODE_TYPES.CallExpression) {
      const call = node as TSESTree.CallExpression;
      if (call.callee.type === AST_NODE_TYPES.Identifier) {
        if (call.callee.name === 'eval') return true;
      }
      if (
        call.callee.type === AST_NODE_TYPES.MemberExpression &&
        call.callee.property.type === AST_NODE_TYPES.Identifier &&
        call.callee.property.name === 'eval'
      ) {
        return true;
      }
    }

    if (
      node.type === AST_NODE_TYPES.NewExpression &&
      node.callee.type === AST_NODE_TYPES.Identifier
    ) {
      if (node.callee.name === 'Function') return true;
    }

    return false;
  },
};
