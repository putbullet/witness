import { Route , Routes } from "react-router";
import LoginPage from "./pages/LoginPage";
import './App.css';

export default function App(){
  return(
    <Routes>
      <Route path="/" element={<LoginPage />}/>
      <Route path="/login" element={<LoginPage />}/>
    </Routes>
  )
}