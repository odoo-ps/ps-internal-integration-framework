// CommonJS so that `require` honours the NODE_PATH pre-commit sets for the hook's additional_dependencies
const stylelint = require("stylelint");

const ruleName = "odoo-ps/block-single-line-single-declaration";
const messages = stylelint.utils.ruleMessages(ruleName, {
  expected: "Blocks with a single statement must be written on a single line."
});

const { report } = stylelint.utils;

const ruleFunction = (primaryOption) => {
  return (root, result) => {
    root.walkRules((rule) => {
      if (!rule.nodes?.length) return;

      const { decls, meaningfulCount } = rule.nodes.reduce(
        (acc, node) => {
          if (node.type === "decl") acc.decls.push(node);
          if (node.type !== "comment") acc.meaningfulCount++;
          return acc;
        },
        { decls: [], meaningfulCount: 0 }
      );

      if (decls.length !== 1 || meaningfulCount !== 1) return;

      const decl = decls[0];

      if (decl.toString().includes("\n")) return;

      const ruleText = rule.toString();
      const openBrace = ruleText.indexOf("{");
      const closeBrace = ruleText.lastIndexOf("}");

      if (openBrace === -1 || closeBrace === -1) return;

      const blockContent = ruleText.slice(openBrace + 1, closeBrace);

      if (blockContent.includes("\n")) {
        report({
          ruleName,
          result,
          message: messages.expected,
          node: rule
        });
      }
    });
  };
};

ruleFunction.ruleName = ruleName;
ruleFunction.messages = messages;

module.exports = stylelint.createPlugin(ruleName, ruleFunction);
