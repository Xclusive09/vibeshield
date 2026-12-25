import { AST_NODE_TYPES } from '@typescript-eslint/types';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule } from '../../types/index.js';

export const unguardedEndpointRule: AstRule = {
  id: 'VS-005',
  name: 'unguarded-endpoint',
  description: 'Detects route handler definitions without authentication guards',
  check: (node: TSESTree.Node): boolean => {
    if (node.type !== AST_NODE_TYPES.Decorator) return false;

    const decorator = node as TSESTree.Decorator;
    if (decorator.expression.type !== AST_NODE_TYPES.CallExpression) return false;

    const expr = decorator.expression as TSESTree.CallExpression;
    if (expr.callee.type !== AST_NODE_TYPES.Identifier) return false;

    const httpMethods = ['Get', 'Post', 'Put', 'Patch', 'Delete', 'All'];
    if (!httpMethods.includes(expr.callee.name)) return false;

    let parent = node.parent;
    while (parent) {
      if (
        parent.type === AST_NODE_TYPES.ClassDeclaration ||
        parent.type === AST_NODE_TYPES.ClassExpression
      ) {
        const classBody = parent.body?.body || [];
        const hasGuardDecorator = classBody.some((member) => {
          if (member.type === AST_NODE_TYPES.MethodDefinition) {
            for (const dec of member.decorators || []) {
              if (
                dec.expression.type === AST_NODE_TYPES.CallExpression &&
                dec.expression.callee.type === AST_NODE_TYPES.Identifier &&
                dec.expression.callee.name === 'UseGuards'
              ) {
                return true;
              }
            }
          }
          return false;
        });

        if (!hasGuardDecorator) {
          const classDecorators = parent.decorators || [];
          for (const dec of classDecorators) {
            if (
              dec.expression.type === AST_NODE_TYPES.CallExpression &&
              dec.expression.callee.type === AST_NODE_TYPES.Identifier &&
              dec.expression.callee.name === 'UseGuards'
            ) {
              return false;
            }
          }
          return true;
        }
        return false;
      }
      parent = parent.parent!;
    }

    return false;
  },
};
