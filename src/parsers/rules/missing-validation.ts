import { AST_NODE_TYPES } from '@typescript-eslint/types';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule } from '../../types/index.js';

export const missingValidationRule: AstRule = {
  id: 'VS-002',
  name: 'missing-validation',
  description:
    "Detects controller methods that accept request body with 'any' type instead of validated DTOs",
  check: (node: TSESTree.Node): boolean => {
    if (node.type !== AST_NODE_TYPES.Identifier) return false;

    const ident = node as TSESTree.Identifier;
    if (
      ident.name !== 'body' &&
      ident.name !== 'createDto' &&
      ident.name !== 'updateDto' &&
      ident.name !== 'signupDto' &&
      ident.name !== 'loginDto'
    ) {
      return false;
    }

    const typeAnnotation = ident.typeAnnotation?.typeAnnotation;
    if (!typeAnnotation) return false;

    if (typeAnnotation.type === AST_NODE_TYPES.TSAnyKeyword) {
      return true;
    }

    if (
      typeAnnotation.type === AST_NODE_TYPES.TSTypeReference &&
      typeAnnotation.typeName.type === AST_NODE_TYPES.Identifier
    ) {
      if (typeAnnotation.typeName.name === 'any') {
        return true;
      }
    }

    return false;
  },
};
