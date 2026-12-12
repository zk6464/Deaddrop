'use client';

import { useState } from 'react';

type Props = {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
  placeholder?: string;
  autoComplete: 'new-password' | 'off';
};

/** Terminal-styled password input with a show/hide toggle. The input has no
 *  `name`, so it can never be included in a native form submission. */
export function PasswordField({ id, label, value, onChange, disabled, placeholder, autoComplete }: Props) {
  const [show, setShow] = useState(false);
  return (
    <div className="pw">
      <label className="label" htmlFor={id}>
        &gt; {label}
      </label>
      <div className="field pw-row">
        <input
          id={id}
          type={show ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          disabled={disabled}
          placeholder={placeholder}
          autoComplete={autoComplete}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
        />
        <button
          type="button"
          className="pw-toggle"
          onClick={() => setShow(!show)}
          aria-pressed={show}
          aria-label="show password"
        >
          {show ? '[ HIDE ]' : '[ SHOW ]'}
        </button>
      </div>
    </div>
  );
}
