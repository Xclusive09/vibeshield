import { AST_NODE_TYPES } from '@typescript-eslint/types';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule } from '../../types/index.js';

export const insecureRandomRule: AstRule = {
  id: 'VS-006',
  name: 'insecure-random',
  description:
    'Detects use of Math.random() in security-sensitive contexts (tokens, filenames, etc.)',
  check: (node: TSESTree.Node): boolean => {
    if (node.type !== AST_NODE_TYPES.CallExpression) return false;

    const call = node as TSESTree.CallExpression;
    if (
      call.callee.type === AST_NODE_TYPES.MemberExpression &&
      call.callee.object.type === AST_NODE_TYPES.Identifier &&
      call.callee.object.name === 'Math' &&
      call.callee.property.type === AST_NODE_TYPES.Identifier &&
      call.callee.property.name === 'random'
    ) {
      let parent = node.parent;
      let depth = 0;
      while (parent && depth < 10) {
        if (parent.type === AST_NODE_TYPES.VariableDeclaration) {
          const decl = parent as TSESTree.VariableDeclaration;
          for (const d of decl.declarations) {
            if (d.id.type === AST_NODE_TYPES.Identifier) {
              const name = d.id.name.toLowerCase();
              if (
                name.includes('token') ||
                name.includes('secret') ||
                name.includes('key') ||
                name.includes('filename') ||
                name.includes('nonce') ||
                name.includes('salt')
              ) {
                return true;
              }
            }
          }
        }

        if (
          parent.type === AST_NODE_TYPES.CallExpression &&
          (parent as TSESTree.CallExpression).arguments.length > 0
        ) {
          const parentCall = parent as TSESTree.CallExpression;
          if (
            parentCall.callee.type === AST_NODE_TYPES.MemberExpression &&
            parentCall.callee.property.type === AST_NODE_TYPES.Identifier
          ) {
            const methodName = parentCall.callee.property.name.toLowerCase();
            if (
              methodName.includes('hash') ||
              methodName.includes('encrypt') ||
              methodName.includes('sign') ||
              methodName.includes('generate')
            ) {
              return true;
            }
          }
        }

        parent = parent.parent!;
        depth++;
      }
    }

    return false;
  },
};
