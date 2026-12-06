import {createRoot} from 'react-dom/client';
import App from './App.tsx';
import './index.css';

// Mount the ScamShield AI (VerityCheck) React application into #root.
createRoot(document.getElementById('root')!).render(<App />);
