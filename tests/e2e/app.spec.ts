import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('login page renders with attribution and passes WCAG 2.2 AA axe-core checks', async ({
  page,
}) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Threat Modelling Studio' })).toBeVisible();
  await expect(page.getByText('Created by Ian Loe, Tactics Solutions')).toBeVisible();

  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag22aa'])
    .analyze();
  expect(results.violations).toEqual([]);
});
