document.addEventListener('click', event => {
  const close = event.target.closest('.flash-close');
  if (close) close.parentElement.remove();
});

document.addEventListener('change', event => {
  if (event.target.name === 'operation') {
    document.querySelectorAll('[data-operation]').forEach(group => {
      group.hidden = group.dataset.operation !== event.target.value;
      if (!group.hidden) group.querySelectorAll('input[type="checkbox"]').forEach(input => { input.checked = true; });
    });
  }
  if (event.target.matches('[data-dataset-columns]')) {
    const option = event.target.selectedOptions[0];
    const select = document.querySelector('#column-select');
    if (!select) return;
    const fields = (option?.dataset.columns || '').split(',').filter(Boolean);
    select.replaceChildren(...fields.map(field => {
      const item = document.createElement('option');
      item.value = field;
      item.textContent = field;
      return item;
    }));
    select.disabled = fields.length === 0;
  }
});

document.querySelectorAll('[data-dataset-columns]').forEach(select => {
  const event = new Event('change', { bubbles: true });
  select.dispatchEvent(event);
});

document.querySelectorAll('form[data-confirm]').forEach(form => {
  form.addEventListener('submit', event => {
    const expected = form.dataset.confirm;
    if (expected && !window.confirm(expected)) event.preventDefault();
  });
});

document.querySelectorAll('[data-sortable]').forEach(button => {
  button.addEventListener('click', () => {
    const table = button.closest('[data-sort-table]');
    const body = table?.querySelector('tbody');
    if (!body) return;
    const index = Number(button.dataset.sortable);
    const rows = [...body.rows];
    const ascending = button.dataset.direction !== 'asc';
    rows.sort((a, b) => {
      const left = a.cells[index]?.dataset.sortValue || a.cells[index]?.innerText || '';
      const right = b.cells[index]?.dataset.sortValue || b.cells[index]?.innerText || '';
      const n1 = Number(left), n2 = Number(right);
      const cmp = left !== '' && right !== '' && Number.isFinite(n1) && Number.isFinite(n2) ? n1 - n2 : left.localeCompare(right, 'ru');
      return ascending ? cmp : -cmp;
    });
    rows.forEach(row => body.appendChild(row));
    button.dataset.direction = ascending ? 'asc' : 'desc';
  });
});
