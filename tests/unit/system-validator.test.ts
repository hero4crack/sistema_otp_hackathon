import { describe, it, expect } from 'vitest';
import { SystemValidator } from '../../src/validator/system-validator.js';

describe('SystemValidator - Auditoría y Validación Soberana Mincyt 100 Pts', () => {
  it('debe ejecutar la suite de validación completa y alcanzar 100% de cumplimiento (100/100 pts)', async () => {
    const report = await SystemValidator.runFullValidation();

    expect(report.overallPassed).toBe(true);
    expect(report.totalScore).toBe(100);
    expect(report.maxScore).toBe(100);
    expect(report.compliancePercent).toBe(100);
    expect(report.summary.failedChecks).toBe(0);
    expect(report.summary.passedChecks).toBeGreaterThanOrEqual(15);

    // Verificar las 7 dimensiones
    expect(report.dimensions['Buenas Prácticas, Limpieza y Seguridad'].passed).toBe(true);
    expect(report.dimensions['Ejecución Técnica y Funcionalidad'].passed).toBe(true);
    expect(report.dimensions['Uso e Integración de Inteligencia Artificial'].passed).toBe(true);
    expect(report.dimensions['Impacto y Viabilidad'].passed).toBe(true);
    expect(report.dimensions['Innovación y Creatividad'].passed).toBe(true);
    expect(report.dimensions['Diseño y Experiencia de Usuario (UX/UI)'].passed).toBe(true);
    expect(report.dimensions['Presentación'].passed).toBe(true);
  });
});
