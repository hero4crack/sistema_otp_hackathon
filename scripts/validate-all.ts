#!/usr/bin/env node
/**
 * Script Ejecutable: Validador Soberano del Sistema TOTP (RFC 6238)
 * Ejecución: npx tsx scripts/validate-all.ts  ó  npm run validate
 */

import { SystemValidator } from '../src/validator/system-validator.js';

// Colores ANSI para terminal
const c = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
  bgGreen: '\x1b[42m\x1b[30m',
  bgRed: '\x1b[41m\x1b[37m',
};

async function main() {
  console.log(`\n${c.bold}${c.cyan}========================================================================${c.reset}`);
  console.log(`${c.bold}${c.cyan}   🛡️  VALIDADOR SOBERANO INTEGRAL — RETO OTP HACKATHON 2026 🛡️   ${c.reset}`);
  console.log(`${c.bold}${c.cyan}   Cumplimiento Oficial Términos de Referencia Mincyt (/pdf)            ${c.reset}`);
  console.log(`${c.bold}${c.cyan}========================================================================${c.reset}\n`);

  console.log(`${c.gray}Iniciando validación exhaustiva de módulos y especificaciones técnicas...${c.reset}\n`);

  try {
    const report = await SystemValidator.runFullValidation();

    console.log(`${c.bold}📋 RESULTADOS POR CRITERIO INDIVIDUAL:${c.reset}`);
    console.log(`${c.gray}------------------------------------------------------------------------${c.reset}`);

    for (const check of report.checks) {
      const icon = check.passed ? `${c.green}✔ PASADO${c.reset}` : `${c.red}✖ FALLADO${c.reset}`;
      const scoreStr = `${check.score}/${check.maxScore} pts`;
      console.log(` ${icon} [${scoreStr.padStart(10)}] ${c.bold}${check.name}${c.reset}`);
      console.log(`    ${c.gray}Categoría:${c.reset} ${check.category}`);
      console.log(`    ${c.gray}Detalle:${c.reset}   ${check.details}`);
      if (check.error) {
        console.log(`    ${c.red}Error:${c.reset}     ${check.error}`);
      }
      console.log('');
    }

    console.log(`${c.bold}📊 EVALUACIÓN POR DIMENSIONES DEL MINCYT (100 PUNTOS):${c.reset}`);
    console.log(`${c.gray}------------------------------------------------------------------------${c.reset}`);

    for (const [dimName, dim] of Object.entries(report.dimensions)) {
      const status = dim.passed ? `${c.green}COMPLETO${c.reset}` : `${c.red}INCOMPLETO${c.reset}`;
      const score = `${dim.obtainedScore}/${dim.maxScore} pts (${dim.weightPercent}%)`;
      console.log(` • ${dimName.padEnd(46)}: ${c.bold}${score.padStart(16)}${c.reset} [${status}]`);
    }

    console.log(`\n${c.bold}📈 RESUMEN EJECUTIVO:${c.reset}`);
    console.log(`${c.gray}------------------------------------------------------------------------${c.reset}`);
    console.log(` • Total pruebas ejecutadas : ${c.bold}${report.summary.totalChecks}${c.reset}`);
    console.log(` • Pruebas aprobadas        : ${c.green}${c.bold}${report.summary.passedChecks}${c.reset}`);
    console.log(` • Pruebas fallidas         : ${report.summary.failedChecks > 0 ? c.red : c.green}${c.bold}${report.summary.failedChecks}${c.reset}`);
    console.log(` • Tiempo de ejecución      : ${report.summary.durationMs} ms`);
    console.log(` • Puntuación Final Mincyt  : ${c.bold}${report.totalScore} / ${report.maxScore} pts${c.reset}`);
    console.log(` • Cumplimiento del Sistema : ${c.bold}${report.compliancePercent}%${c.reset}\n`);

    if (report.overallPassed && report.totalScore === report.maxScore) {
      console.log(`${c.bgGreen}${c.bold}   🏆 ¡SISTEMA 100% SOBERANO, INDEPENDIENTE Y COMPATIBLE CON EL RETO!   ${c.reset}\n`);
      process.exit(0);
    } else {
      console.log(`${c.bgRed}${c.bold}   ⚠️ EL SISTEMA PRESENTA BRECHAS RESPECTO A LOS REQUISITOS DEL PDF   ${c.reset}\n`);
      process.exit(1);
    }
  } catch (err: any) {
    console.error(`\n${c.red}${c.bold}Error fatal ejecutando el validador:${c.reset}`, err);
    process.exit(1);
  }
}

main();
