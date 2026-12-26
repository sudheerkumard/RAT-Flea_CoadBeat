import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';

const saved = localStorage.getItem('coadbeat_theme');
if (saved === 'light') {
  document.documentElement.classList.remove('dark');
  document.documentElement.classList.add('light');
} else {
  document.documentElement.classList.add('dark');
  document.documentElement.classList.remove('light');
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
