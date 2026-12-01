/** @type {import('prettier').Config} */

// Load local overrides if exists
let localConfig = {};
try {
    localConfig = require("./.prettierrc.local.cjs");
} catch (e) {}

const config = {
    plugins: [require.resolve("@prettier/plugin-xml"), require.resolve("prettier-plugin-organize-imports")],
    bracketSpacing: true,
    bracketSameLine: true,
    singleAttributePerLine: false,
    printWidth: 120,
    proseWrap: "always",
    semi: true,
    trailingComma: "es5",
    xmlWhitespaceSensitivity: "strict",
    tabWidth: 4,
    xmlSelfClosingSpace: false,
    useTabs: false,
    overrides: [
        {
            files: "*.xml",
            options: {
                printWidth: 150,
            },
        },
    ],
};

module.exports = {...config, ...localConfig};
