import { AST_NODE_TYPES } from '@typescript-eslint/types';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule } from '../../types/index.js';

export const hardcodedSecretRule: AstRule = {
  id: 'VS-004',
  name: 'hardcoded-secret',
  description: 'Detects hardcoded secrets, API keys, or passwords in source code',
  check: (node: TSESTree.Node): boolean => {
    if (
      node.type === AST_NODE_TYPES.VariableDeclarator &&
      node.init?.type === AST_NODE_TYPES.Literal
    ) {
      const init = node.init as TSESTree.Literal;
      if (typeof init.value === 'string' && node.id.type === AST_NODE_TYPES.Identifier) {
        const varName = node.id.name.toLowerCase();
        if (
          (varName.includes('password') ||
            varName.includes('secret') ||
            varName.includes('key') ||
            varName.includes('token')) &&
          init.value.length > 8 &&
          !init.value.startsWith('{{') &&
          !init.value.startsWith('process.')
        ) {
          return true;
        }
      }
    }

    return false;
  },
};
